package httpapp

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/NetherQuartz/cu-chi/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
	"time"
)

func TestTrafficOwnershipRotationResetsAndRetention(t *testing.T) {
	a, admin, server, w, _ := vpnSetup(t)
	ctx := context.Background()
	alice, bob := account(t, a, "user"), account(t, a, "user")
	d := deviceFor(t, a, alice, "Alice phone")
	p := issueFor(t, a, alice, d)
	applyJob(t, a, w, "")
	db := deviceFor(t, a, bob, "Bob phone")
	pb := issueFor(t, a, bob, db)
	applyJob(t, a, w, "")
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-10*time.Minute + 999*time.Nanosecond)
	sample := telemetry.Sample{At: at, Boot: "boot", Epoch: "runtime", Interface: "eth0", CPU: 100, Idle: 20, Cores: 2, MemoryTotal: 1000, MemoryUsed: 400, DiskTotal: 1000, DiskUsed: 200, Tunnel: true, Peers: []telemetry.Peer{{Key: p.PublicKey, RX: 100, TX: 200, Handshake: at.Unix()}, {Key: pb.PublicKey, RX: 800, TX: 900}}}
	save := func() {
		t.Helper()
		if err := a.db.SaveObservation(ctx, server, sample, ""); err != nil {
			t.Fatal(err)
		}
	}
	read := func(i identity, path string) store.Traffic {
		t.Helper()
		r := request(a, "GET", path, i, "")
		requireStatus(t, r, 200)
		var v store.Traffic
		if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	save()
	sample.At = sample.At.Add(time.Minute)
	sample.Peers[0].RX += 60
	sample.Peers[0].TX += 120
	sample.Peers[1].RX += 600
	save()
	save() // Retry must not double count.
	result := read(alice, "/api/traffic?period=day")
	if len(result.Rows) != 1 || result.Rows[0].Upload != 60 || result.Rows[0].Download != 120 {
		t.Fatalf("ownership/deltas: %+v", result.Rows)
	}
	if len(read(alice, "/api/traffic?device_id="+db).Rows) != 0 {
		t.Fatal("cross-user device leaked")
	}
	requireStatus(t, request(a, "GET", "/api/traffic?user_id="+bob.user.ID, alice, ""), 403)
	requireStatus(t, request(a, "GET", "/api/admin/monitoring", alice, ""), 403)
	if len(read(admin, "/api/traffic").Rows) != 2 {
		t.Fatal("admin missing user aggregate")
	}
	for _, point := range result.History {
		if point.Upload != 0 && point.Upload != 60 {
			t.Fatal("foreign history leaked")
		}
	}
	sample.At = sample.At.Add(time.Minute)
	sample.Epoch = "restart"
	sample.Peers[0].RX = 90000
	sample.Peers[0].TX = 90000
	save()
	if v := read(alice, "/api/traffic"); v.Rows[0].Upload != 60 {
		t.Fatal("restart introduced a spike")
	}
	sample.At = sample.At.Add(4 * time.Minute)
	sample.Peers[0].RX += 10
	save()
	if v := read(alice, "/api/traffic"); v.Rows[0].Upload != 70 || v.Rows[0].Gaps < 2 {
		t.Fatal("gap accounting lost", v)
	}
	p2 := issueFor(t, a, alice, d)
	applyJob(t, a, w, "")
	sample.At = sample.At.Add(time.Minute)
	sample.Peers[0] = telemetry.Peer{Key: p2.PublicKey}
	save()
	sample.At = sample.At.Add(time.Minute)
	sample.Peers[0].RX = 30
	sample.Peers[0].TX = 40
	save()
	if v := read(alice, "/api/traffic"); len(v.Rows) != 1 || v.Rows[0].Upload != 100 || v.Rows[0].Download != 160 {
		t.Fatal("rotation lost totals", v)
	}
	// Add a second server/profile: one device now has two independent pair totals.
	other := cryptobox.ID()
	_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: other, Name: "Second VPS", Hostname: "192.0.2.11", SSHPort: 22, SSHUser: "root", Fingerprint: "test"}, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	key := awg.NewKeys().Public
	_, err = a.db.Pool.Exec(ctx, `INSERT INTO profiles(id,device_id,server_id,revision,address,public_key,encrypted_keys,desired,state) VALUES($1,$2,$3,3,'10.66.0.9',$4,$5,false,'ready')`, cryptobox.ID(), d, other, key, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	next := sample
	next.Peers = []telemetry.Peer{{Key: key}}
	if err = a.db.SaveObservation(ctx, other, next, ""); err != nil {
		t.Fatal(err)
	}
	next.At = next.At.Add(time.Minute)
	next.Peers[0].RX = 20
	if err = a.db.SaveObservation(ctx, other, next, ""); err != nil {
		t.Fatal(err)
	}
	if v := read(alice, "/api/traffic?server_id="+other); len(v.Rows) != 1 || v.Rows[0].Upload != 20 {
		t.Fatal("pair filter", v)
	}
	v := read(alice, "/api/traffic?device_id="+d)
	var sum int64
	for _, r := range v.Rows {
		sum += r.Upload
	}
	if len(v.Rows) != 2 || sum != 120 {
		t.Fatal("device across servers", v)
	}
	// Device deletion must not delete measured history or expose it to other owners.
	requireStatus(t, request(a, "POST", "/api/devices/"+d+"/revoke", alice, ""), 202)
	if _, err = a.db.Pool.Exec(ctx, `UPDATE profiles SET state='revoked',desired=false WHERE device_id=$1`, d); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(a, "DELETE", "/api/devices/"+d, alice, ""), 204)
	if len(read(alice, "/api/traffic").Rows) != 2 {
		t.Fatal("deleted device history lost")
	}
	if _, err = a.db.Pool.Exec(ctx, `UPDATE traffic_samples SET at=at-interval '40 days'; UPDATE host_samples SET at=at-interval '40 days'`); err != nil {
		t.Fatal(err)
	}
	if err = a.db.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	v = read(alice, "/api/traffic")
	sum = 0
	for _, r := range v.Rows {
		if r.Upload != 0 {
			t.Fatal("expired details retained")
		}
		sum += r.LifetimeUpload
	}
	if sum != 120 {
		t.Fatal("retention deleted lifetime totals")
	}
}
func TestLocationAndMonitoringAPI(t *testing.T) {
	a, admin, server, _, _ := vpnSetup(t)
	user := account(t, a, "user")
	path := "/api/admin/servers/" + server + "/location"
	body := `{"country_code":"NL","city":"Amsterdam"}`
	requireStatus(t, request(a, "PATCH", path, user, body), 403)
	bad := admin
	bad.csrf = ""
	requireStatus(t, request(a, "PATCH", path, bad, body), 403)
	for _, payload := range []string{`{"country_code":"XX","city":"test"}`, `{"country_code":"NL","city":"a\nb"}`} {
		requireStatus(t, request(a, "PATCH", path, admin, payload), 400)
	}
	requireStatus(t, request(a, "PATCH", path, admin, body), 204)
	services := request(a, "GET", "/api/services", user, "")
	requireStatus(t, services, 200)
	if !strings.Contains(services.Body.String(), "Amsterdam") || strings.Contains(services.Body.String(), "hostname") || strings.Contains(services.Body.String(), "192.0.2") {
		t.Fatal("public metadata/redaction")
	}
	for _, url := range []string{"/api/admin/monitoring", "/api/admin/servers/" + server + "/history?period=hour", "/api/traffic?period=month", "/flags/nl.svg", "/countries.json"} {
		requireStatus(t, request(a, "GET", url, admin, ""), 200)
	}
	requireStatus(t, request(a, "GET", "/flags/xx.svg", admin, ""), 404)
	requireStatus(t, request(a, "GET", "/api/traffic?period=invalid", user, ""), 400)
	requireStatus(t, request(a, "GET", "/api/traffic?server_id=invalid", user, ""), 400)
}

func TestHostAlertsAndHistory(t *testing.T) {
	a, admin, server, _, _ := vpnSetup(t)
	ctx := context.Background()
	user := account(t, a, "user")
	requireStatus(t, request(a, "POST", "/api/push/subscription", admin, pushBody("https://fcm.googleapis.com/fcm/send/monitor")), 204)
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-6 * time.Minute)
	save := func(issue string) {
		t.Helper()
		if err := a.db.SaveObservation(ctx, server, telemetry.Sample{At: at, Boot: "host", Tunnel: true}, issue); err != nil {
			t.Fatal(err)
		}
	}
	count := func(who identity, n int) {
		t.Helper()
		notices, err := a.db.Inbox(ctx, who.user)
		if err != nil || len(notices) != n {
			t.Fatalf("inbox %+v: %v", notices, err)
		}
	}
	save("")
	at = at.Add(time.Minute)
	first := at
	save("collection_failed")
	save("collection_failed") // A retry is not a second poll.
	at = at.Add(time.Minute)
	save("collection_failed")
	count(admin, 0)
	at = at.Add(time.Minute)
	save("collection_failed")
	count(admin, 1)
	at = at.Add(time.Minute)
	save("collection_failed")
	count(admin, 1)
	count(user, 0)
	monitors, err := a.db.Monitors(ctx)
	if err != nil || len(monitors) != 1 || !monitors[0].Incident || monitors[0].Failures != 4 || !monitors[0].FailedSince.Equal(first) || !monitors[0].SucceededAt.Equal(first.Add(-time.Minute)) {
		t.Fatalf("incident timing %+v: %v", monitors, err)
	}
	if _, err = a.db.NextProbe(ctx); err == nil {
		t.Fatal("redundant SSH management alert risk")
	}
	push := func(kind string) {
		t.Helper()
		if err := a.db.QueuePush(ctx); err != nil {
			t.Fatal(err)
		}
		job, err := a.db.ClaimPush(ctx)
		if err != nil || !job.Eligible || job.Kind != kind || job.ServerName != "Test VPS" {
			t.Fatal("unexpected push", job.Kind, job.Eligible, job.ServerName, err)
		}
		if err = a.db.FinishPush(ctx, job, 201, false); err != nil {
			t.Fatal(err)
		}
	}
	push("host_offline")
	at = at.Add(time.Minute)
	save("")
	count(admin, 1)
	at = at.Add(time.Minute)
	save("")
	count(admin, 2)
	count(user, 0)
	push("host_recovered")
	history, err := a.db.HostHistory(ctx, server, first.Add(-time.Minute))
	if err != nil || len(history) != 7 || !history[1].Missing || history[1].Issue != "collection_failed" || history[5].ReceiveRate != nil || history[6].ReceiveRate == nil {
		t.Fatalf("history or counter reset: %+v %v", history, err)
	}
	for _, who := range []identity{admin, user} {
		r := request(a, "GET", "/api/traffic?period=month&server_id="+server, who, "")
		requireStatus(t, r, 200)
		var data store.Traffic
		if err = json.Unmarshal(r.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		if who.user.Role == "admin" {
			if len(data.Checks) != 4 || data.Checks[1].Issue != "collection_failed" || !data.Checks[1].At.Equal(first) {
				t.Fatalf("timeline %+v", data.Checks)
			}
		} else if len(data.Checks) != 0 {
			t.Fatal("host failures exposed to user")
		}
	}
	admin.user.Role = "user"
	count(admin, 0)
}

func TestConfirmedIncidentSurvivesLongWorkerPause(t *testing.T) {
	a, admin, server, _, _ := vpnSetup(t)
	ctx := context.Background()
	start := time.Now().UTC().Truncate(time.Microsecond).Add(-30 * time.Minute)
	save := func(minute int, failure string) {
		t.Helper()
		if err := a.db.SaveObservation(ctx, server, telemetry.Sample{At: start.Add(time.Duration(minute) * time.Minute)}, failure); err != nil {
			t.Fatal(err)
		}
	}
	save(0, "monitor_timeout")
	save(1, "monitor_timeout")
	save(2, "monitor_timeout")
	save(15, "docker_unavailable")
	monitors, err := a.db.Monitors(ctx)
	if err != nil || len(monitors) != 1 || !monitors[0].Incident || monitors[0].FailedSince == nil || !monitors[0].FailedSince.Equal(start) || monitors[0].Failures != 1 || monitors[0].Error != "docker_unavailable" {
		t.Fatalf("incident after missed checks %+v: %v", monitors, err)
	}
	save(16, "")
	save(25, "")
	if notices, err := a.db.Inbox(ctx, admin.user); err != nil || len(notices) != 1 {
		t.Fatal("two successes across a long pause must not close the incident", err)
	}
	save(26, "")
	if notices, err := a.db.Inbox(ctx, admin.user); err != nil || len(notices) != 2 {
		t.Fatal("expected one recovery", err)
	}
}

func monitoredXHTTPServer(t *testing.T) (*App, identity, string) {
	t.Helper()
	ctx := context.Background()
	a := testApp(t)
	admin := account(t, a, "admin")
	id := cryptobox.ID()
	_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: id, Name: "Xray only", Hostname: "192.0.2.15", SSHPort: 22, SSHUser: "root", Fingerprint: "test"}, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.db.Pool.Exec(ctx, `INSERT INTO xray_nodes(server_id, identity, public_key, short_id, revision, applied, transport, domain) VALUES($1,'test','test','test',1,1,'xhttp','test.example')`, id)
	if err != nil {
		t.Fatal(err)
	}
	return a, admin, id
}

func TestXrayOnlyMonitoringAndMaintenance(t *testing.T) {
	ctx := context.Background()
	a, admin, id := monitoredXHTTPServer(t)
	target, err := a.db.Target(ctx, id)
	if err != nil || target.XHTTPDomain != "test.example" {
		t.Fatal("missing XHTTP site target", err)
	}
	candidate, err := a.db.NextMonitor(ctx)
	if err != nil || candidate != id {
		t.Fatal("Xray-only server missing from SSH monitor", err)
	}
	if _, err = a.db.NextProbe(ctx); err == nil {
		t.Fatal("Xray server scheduled for AWG probe")
	}
	if err = a.db.Maintenance(ctx, admin.user, id, 60); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-20 * time.Minute)
	poll := func(xray, site bool) {
		t.Helper()
		at = at.Add(time.Minute)
		if err := a.db.SaveObservation(ctx, id, telemetry.Sample{At: at, Xray: &xray, Site: &site}, ""); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		poll(false, false)
	}
	if err = a.db.Maintenance(ctx, admin.user, id, 0); err != nil {
		t.Fatal(err)
	}
	poll(false, false)
	poll(false, false)
	at = at.Add(6 * time.Minute)
	poll(true, false)
	poll(true, false)
	if n, err := a.db.UnreadCount(ctx, admin.user); err != nil || n != 0 {
		t.Fatal("maintenance or polling gap opened incident", err)
	}
	poll(true, false)
	poll(true, false)
	notices, err := a.db.Inbox(ctx, admin.user)
	if err != nil || len(notices) != 1 || notices[0].Kind != "host_offline" {
		t.Fatal("missing Xray alert", err)
	}
	monitors, err := a.db.Monitors(ctx)
	if err != nil || len(monitors) != 1 || monitors[0].Error != "site_stopped" || monitors[0].Latest.Missing {
		t.Fatal("failed website confused with SSH failure", err)
	}
	poll(true, true)
	poll(true, true)
	if n, err := a.db.UnreadCount(ctx, admin.user); err != nil || n != 2 {
		t.Fatal("missing Xray recovery", err)
	}
	data, err := a.db.Traffic(ctx, admin.user, store.TrafficFilter{ServerID: id, Since: at.Add(-time.Hour), Bucket: 900})
	if err != nil || len(data.Checks) < 3 || data.Checks[0].Issue != "xray_stopped" || data.Checks[1].Issue != "unobserved" {
		t.Fatalf("polling gap missing %+v: %v", data.Checks, err)
	}
}

func TestOutboundMonitoringNeedsOwnListener(t *testing.T) {
	ctx := context.Background()
	a, admin, entry, w, _ := vpnSetup(t)
	user := account(t, a, "user")
	exit := exitFixture(t, a, admin, w, 17)
	at := time.Now().UTC().Truncate(time.Microsecond)
	up, down := true, false
	poll := func(id string, listener *bool) store.Monitor {
		t.Helper()
		at = at.Add(time.Minute)
		sample := telemetry.Sample{At: at, CPU: 1234, OutboundListener: listener}
		if err := a.db.SaveObservation(ctx, id, sample, ""); err != nil {
			t.Fatal(err)
		}
		items, err := a.db.Monitors(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range items {
			if m.ServerID == id {
				if m.Latest == nil || m.Latest.Missing || m.Latest.CPU != 1234 {
					t.Fatal("listener check lost SSH telemetry")
				}
				return m
			}
		}
		t.Fatal("missing host sample")
		return store.Monitor{}
	}
	for _, id := range []string{entry, exit} {
		if m := poll(id, &up); m.Latest.OutboundListener != nil || m.Error != "" {
			t.Fatal("exit reported on non-exit host")
		}
	}
	confirmExit(t, a, exit, 0)
	if m := poll(exit, nil); m.Error != "outbound_unverified" || m.Latest.OutboundListener != nil {
		t.Fatal("missing configuration was counted as a healthy exit")
	}
	if m := poll(exit, &down); m.Error != "outbound_unverified" || m.Incident {
		t.Fatal("exit incident debounce failed")
	}
	if m := poll(exit, &down); m.Error != "outbound_unverified" || !m.Incident {
		t.Fatal("failed exit was confused with healthy Docker host")
	}
	notices, err := a.db.Inbox(ctx, admin.user)
	if err != nil || len(notices) != 1 || notices[0].Kind != "host_offline" {
		t.Fatal("missing host alert", err)
	}
	if m := poll(exit, &up); !m.Incident {
		t.Fatal("one observation ended the incident")
	}
	if m := poll(exit, &up); m.Error != "" || m.Incident || m.Latest.OutboundListener == nil || !*m.Latest.OutboundListener {
		t.Fatal("listener did not recover")
	}
	if n, err := a.db.UnreadCount(ctx, admin.user); err != nil || n != 2 {
		t.Fatal("missing host recovery", err)
	}
	if n, err := a.db.UnreadCount(ctx, user.user); err != nil || n != 0 {
		t.Fatal("host alert escaped admin audience", err)
	}
}

func TestXHTTPReachabilityDuringSSHFailureAndDNSMismatch(t *testing.T) {
	ctx := context.Background()
	a, admin, id := monitoredXHTTPServer(t)
	user := account(t, a, "user")
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-10 * time.Minute)
	poll := func(check telemetry.Reachability, failure string) {
		t.Helper()
		at = at.Add(time.Minute)
		sample := telemetry.Sample{At: at, Reachability: &check}
		if failure == "" {
			running := true
			sample.Xray, sample.Site, sample.MemoryUsed = &running, &running, 12345
		}
		if err := a.db.SaveObservation(ctx, id, sample, failure); err != nil {
			t.Fatal(err)
		}
	}
	monitor := func() store.Monitor {
		t.Helper()
		rows, err := a.db.Monitors(ctx)
		if err != nil || len(rows) != 1 || rows[0].AttemptedAt == nil || !rows[0].AttemptedAt.Equal(at) {
			t.Fatalf("latest attempt missing: %+v, %v", rows, err)
		}
		return rows[0]
	}
	inbox := func(who identity, count int) []store.Notification {
		t.Helper()
		notices, err := a.db.Inbox(ctx, who.user)
		if err != nil || len(notices) != count {
			t.Fatalf("expected %d notifications, got %+v, %v", count, notices, err)
		}
		return notices
	}

	ok := telemetry.Reachability{DNS: "ok", Site: "ok", Control: "skipped"}
	down := telemetry.Reachability{DNS: "ok", Site: "tcp", Control: "ok"}
	const failure = "ssh_connect_failed"
	poll(ok, "")
	lastSuccess := at
	poll(down, failure)
	poll(down, failure)
	inbox(admin, 0)
	poll(down, failure)
	m := monitor()
	if !m.Incident || m.Error != failure || m.Latest == nil || !m.Latest.At.Equal(lastSuccess) || m.Latest.MemoryUsed != 12345 {
		t.Fatalf("SSH failure overwrote the last good sample or lost the original issue: %+v", m)
	}
	if r := m.Reachability; r == nil || r.Diagnosis != "unreachable" || r.SSH != failure || r.Site != "tcp" || r.Control != "ok" {
		t.Fatalf("latest independent checks missing during SSH failure: %+v", r)
	}
	if n := inbox(admin, 1)[0]; n.Kind != "host_offline" || n.Operation != "net_unreachable" || n.ServerID != id {
		t.Fatalf("wrong incident notification: %+v", n)
	}
	poll(ok, "")
	inbox(admin, 1)
	poll(ok, "")
	if n := inbox(admin, 2)[0]; n.Kind != "host_recovered" {
		t.Fatalf("missing recovery: %+v", n)
	}
	inbox(user, 0)

	poll(telemetry.Reachability{DNS: "mismatch", Site: "ok", Control: "ok"}, "")
	m = monitor()
	if m.Incident || m.Error != "net_dns" || m.Latest == nil || !m.Latest.At.Equal(at) || m.Latest.Missing || m.Latest.MemoryUsed != 12345 {
		t.Fatalf("DNS error discarded fresh SSH metrics: %+v", m)
	}
	path := "/api/admin/servers/" + id + "/history?period=hour"
	requireStatus(t, request(a, "GET", path, user, ""), 403)
	res := request(a, "GET", path, admin, "")
	requireStatus(t, res, 200)
	var points []telemetry.Point
	if err := json.Unmarshal(res.Body.Bytes(), &points); err != nil || len(points) != 7 {
		t.Fatalf("history length %d, error %v", len(points), err)
	}
	for _, p := range points[1:4] {
		if !p.Missing || p.Issue != failure || p.Reachability == nil || p.Reachability.Diagnosis != "unreachable" || p.Reachability.SSH != failure {
			t.Fatalf("missing SSH observation lost its diagnostics: %+v", p)
		}
	}
	if p := points[6]; p.Missing || p.Issue != "net_dns" || p.Reachability == nil || p.Reachability.DNS != "mismatch" || p.MemoryUsed != 12345 {
		t.Fatalf("DNS mismatch confused with a missing observation: %+v", p)
	}
}

func TestXHTTPAddressEditStartsFreshChecks(t *testing.T) {
	ctx := context.Background()
	a, admin, id := monitoredXHTTPServer(t)
	at := time.Now().UTC().Add(-10 * time.Minute)
	poll := func(site string) {
		t.Helper()
		at = at.Add(time.Minute)
		r := &telemetry.Reachability{DNS: "ok", Site: site, Control: "ok"}
		if err := a.db.SaveObservation(ctx, id, telemetry.Sample{At: at, Reachability: r}, "ssh_connect_failed"); err != nil {
			t.Fatal(err)
		}
	}
	poll("ok")
	poll("tcp")
	poll("tcp")
	filter := store.TrafficFilter{ServerID: id, Since: at.Add(-time.Hour), Bucket: 60}
	traffic, err := a.db.Traffic(ctx, admin.user, filter)
	if err != nil || len(traffic.Checks) != 3 || traffic.Checks[1].Reachability == nil || traffic.Checks[1].Reachability.Diagnosis != "unreachable" {
		t.Fatal("site failure under a continuing SSH problem missing in traffic history", traffic.Checks, err)
	}
	v := store.Server{ID: id, Name: "Xray only", Hostname: "192.0.2.16", SSHPort: 22, SSHUser: "root", AuthMethod: "key", EditRevision: 1}
	if err := a.db.EditServer(ctx, admin.user, v, nil); err != nil {
		t.Fatal(err)
	}
	poll("tcp")
	all, err := a.db.Monitors(ctx)
	if err != nil || len(all) != 1 || all[0].Failures != 1 || all[0].Incident {
		t.Fatal("old failures carried to new address", all, err)
	}
	history, err := a.db.HostHistory(ctx, id, filter.Since)
	if err != nil || len(history) != 4 {
		t.Fatal("lost address history", err)
	}
}

func TestMonitorSkipsRetiredServersButKeepsGatewayRoutes(t *testing.T) {
	for _, route := range []string{"ready peer", "AWG gateway", "Xray gateway"} {
		t.Run(route, func(t *testing.T) {
			a, admin, id, w, _ := vpnSetup(t)
			ctx := context.Background()
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := a.db.Pool.Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}
			d := deviceFor(t, a, admin, "Device")
			profile := issueFor(t, a, admin, d)
			applyJob(t, a, w, "")
			requireStatus(t, request(a, "POST", "/api/push/subscription", admin, pushBody("https://fcm.googleapis.com/fcm/send/monitor")), 204)
			exec("UPDATE vpn_preferences SET default_server_id=NULL")
			exec("UPDATE profiles SET desired=false,state='revoking'")
			if route == "Xray gateway" {
				exec("INSERT INTO xray_nodes(server_id, identity, public_key, short_id, revision, applied, published) VALUES($1,'test','test','test',1,1,false)", id)
			}
			at := time.Now().UTC().Add(-8 * time.Minute)
			fail := func() {
				t.Helper()
				at = at.Add(time.Minute)
				if err := a.db.SaveObservation(ctx, id, telemetry.Sample{At: at}, "collection_failed"); err != nil {
					t.Fatal(err)
				}
			}
			for range 3 {
				fail()
			}
			exec("UPDATE profiles SET desired=true,state='pending'")
			fail()
			if _, err := a.db.NextMonitor(ctx); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("missing backoff", err)
			}
			if _, err := a.db.NextProbe(ctx); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("inactive probe", err)
			}
			if n, err := a.db.UnreadCount(ctx, admin.user); err != nil || n != 0 {
				t.Fatal("alert for inactive server", err)
			}
			if route == "ready peer" {
				exec("UPDATE profiles SET state='ready'")
			} else {
				exec(`INSERT INTO gateways(id,device_id,name,hostname,router_ip,ssh_port,ssh_user,host_key_fingerprint,host_key_policy,ssh_auth_method,encrypted_credential,encrypted_lan,created_by)
 VALUES($1,$2,'test','192.0.2.21','192.0.2.22',22,'root','test','manual','key','test','test',$3)`, cryptobox.ID(), d, admin.user.ID)
				if route == "AWG gateway" {
					exec("UPDATE gateways SET applied_profile_id=$1", profile.ID)
				} else {
					exec("UPDATE gateways SET applied_xray_id=$1", id)
				}
			}
			if candidate, err := a.db.NextMonitor(ctx); err != nil || candidate != id {
				t.Fatal("active route should skip backoff", err)
			}
			fail()
			fail()
			if n, err := a.db.UnreadCount(ctx, admin.user); err != nil || n != 0 {
				t.Fatal("prior errors counted on reactivation", err)
			}
			fail()
			if n, err := a.db.UnreadCount(ctx, admin.user); err != nil || n != 1 {
				t.Fatal("missing host alert", err)
			}
			if err := a.db.QueuePush(ctx); err != nil {
				t.Fatal(err)
			}
			exec("UPDATE gateways SET applied_profile_id=NULL,applied_xray_id=NULL")
			exec("UPDATE profiles SET desired=false,state='revoking'")
			if job, err := a.db.ClaimPush(ctx); err != nil || job.Eligible {
				t.Fatal("pending alert not suppressed after retirement", err)
			}
		})
	}
}
