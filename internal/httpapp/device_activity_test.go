package httpapp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/NetherQuartz/cu-chi/internal/telemetry"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

// One device uses both protocols. A subscription download, old totals and
// health checks by themselves must never turn on either indicator.
func TestDeviceActivity(t *testing.T) {
	a, admin, server, w, _ := vpnSetup(t)
	ctx := context.Background()
	alice, bob := account(t, a, "user"), account(t, a, "user")
	device := deviceFor(t, a, alice, "Phone")
	profile := issueFor(t, a, alice, device)
	applyJob(t, a, w, "")
	deploy := "/api/admin/servers/" + server + "/xray"
	requireStatus(t, request(a, "POST", deploy, admin, ""), 204)
	finish := func() string {
		t.Helper()
		job, err := a.db.XNext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		job.StatsLabels = map[string]string{}
		for _, c := range job.Clients {
			seed, err := a.box.Open(c.Secret, "xray-device:"+c.ID)
			if err != nil {
				t.Fatal(err)
			}
			job.StatsLabels[c.ID] = xray.StatsLabel(xray.ClientID(seed, server))
		}
		if err = a.db.XFinish(ctx, job, "www.example.com", ""); err != nil {
			t.Fatal(err)
		}
		return job.StatsLabels[device]
	}
	finish()
	path := "/api/devices/" + device + "/xray"
	requireStatus(t, request(a, "POST", path, alice, ""), 204)
	label := finish()
	if label == "" {
		t.Fatal("missing test device")
	}
	requireStatus(t, request(a, "GET", path+"/import", alice, ""), 200)
	read := func(user identity) store.Device {
		t.Helper()
		r := request(a, "GET", "/api/devices", user, "")
		requireStatus(t, r, 200)
		var list []store.Device
		if err := json.Unmarshal(r.Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		if len(list) != 1 || list[0].ID != device || strings.Contains(r.Body.String(), label) {
			t.Fatal("unexpected inventory")
		}
		return list[0]
	}
	if d := read(alice); d.XrayActivity.Observed || d.XrayActivity.LastSeen != nil {
		t.Fatal("subscription access reported as activity")
	}
	now := time.Now().UTC().Truncate(time.Second)
	running := true
	sample := telemetry.Sample{Tunnel: true, Xray: &running, Boot: "host", Epoch: "awg", Peers: []telemetry.Peer{{Key: profile.PublicKey}}, XrayStats: &telemetry.XrayStats{Epoch: "first"}}
	save := func(age time.Duration, bytes int64) {
		t.Helper()
		sample.At = now.Add(-age)
		sample.XrayStats.Users = map[string]telemetry.XrayTraffic{label: {Down: bytes}, strings.Repeat("a", 32): {Up: 999}}
		if err := a.db.SaveObservation(ctx, server, sample, ""); err != nil {
			t.Fatal(err)
		}
	}
	save(10*time.Minute, 42)
	save(9*time.Minute, 43)
	if d := read(alice); d.XrayActivity.Online || d.XrayActivity.Observed || d.XrayActivity.LastSeen == nil {
		t.Fatal("stale data should only show historical activity")
	}
	save(150*time.Second, 1000)
	if d := read(alice); d.XrayActivity.Online || !d.XrayActivity.Observed {
		t.Fatal("gap was counted as recent traffic")
	}
	sample.Peers[0].Handshake = now.Add(-120 * time.Second).Unix()
	save(120*time.Second, 1000)
	if d := read(alice); !d.AWGActivity.Online || d.XrayActivity.Online {
		t.Fatal("expected only AWG")
	}
	sample.XrayStats.Epoch = "second"
	save(100*time.Second, 2000)
	save(90*time.Second, 0)
	if d := read(alice); d.XrayActivity.Online {
		t.Fatal("restart or reset counted as activity")
	}
	save(60*time.Second, 100)
	for _, user := range []identity{alice, admin} {
		d := read(user)
		if !d.AWGActivity.Online || !d.XrayActivity.Online || !d.XrayActivity.LastSeen.Equal(sample.At) {
			t.Fatal("both protocols should be active")
		}
	}
	r := request(a, "GET", "/api/devices", bob, "")
	requireStatus(t, r, 200)
	if strings.TrimSpace(r.Body.String()) != "[]" {
		t.Fatal("activity exposed to another account")
	}
	if strings.Contains(request(a, "GET", "/api/admin/monitoring", admin, "").Body.String(), label) {
		t.Fatal("private counter label exposed")
	}
	if err := a.db.SaveObservation(ctx, server, telemetry.Sample{At: now.Add(-45 * time.Second)}, "collection_failed"); err != nil {
		t.Fatal(err)
	}
	if d := read(alice); d.AWGActivity.Online || d.XrayActivity.Online || d.AWGActivity.LastSeen == nil || d.XrayActivity.LastSeen == nil {
		t.Fatal("failed check must preserve only last seen")
	}
	sample.Peers = nil
	save(30*time.Second, 105)
	if d := read(alice); d.AWGActivity.Online || !d.XrayActivity.Online {
		t.Fatal("expected only Xray")
	}
	requireStatus(t, request(a, "DELETE", path, alice, ""), 204)
	if d := read(alice); d.XrayActivity.Online || d.XrayActivity.LastSeen == nil {
		t.Fatal("revocation did not clear activity")
	}
	finish()
	requireStatus(t, request(a, "DELETE", "/api/devices/"+device+"?local=true", alice, ""), 202)
}
