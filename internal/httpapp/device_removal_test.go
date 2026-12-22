package httpapp

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/NetherQuartz/cu-chi/internal/telemetry"
	"github.com/jackc/pgx/v5"
)

func TestLocalDeviceRemoval(t *testing.T) {
	a, admin, server, w, remote := vpnSetup(t)
	ctx := context.Background()
	owner, other := account(t, a, "user"), account(t, a, "user")
	d := deviceFor(t, a, owner, "Phone")
	p := issueFor(t, a, owner, d)
	applyJob(t, a, w, "")
	start := time.Now().Add(-time.Minute)
	for i := 0; i < 2; i++ {
		v := telemetry.Sample{At: start.Add(time.Duration(i) * time.Second), Peers: []telemetry.Peer{{Key: p.PublicKey, RX: int64(i) * 100}}}
		if err := a.db.SaveObservation(ctx, server, v, ""); err != nil {
			t.Fatal(err)
		}
	}
	// The same device also has a live subscription on a separate VPS.
	x := cryptobox.ID()
	_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: x, Name: "Xray VPS", Hostname: "192.0.2.21", SSHPort: 22, SSHUser: "root", Fingerprint: "test"}, a.box.Seal([]byte("fake"), "server:"+x))
	if err != nil {
		t.Fatal(err)
	}
	finishX := func(job store.XWork) {
		t.Helper()
		if err := a.db.XFinish(ctx, job, "www.example.com", ""); err != nil {
			t.Fatal(err)
		}
	}
	nextX := func() store.XWork {
		t.Helper()
		job, err := a.db.XNext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	requireStatus(t, request(a, "POST", "/api/admin/servers/"+x+"/xray", admin, ""), 204)
	finishX(nextX())
	path := "/api/devices/" + d
	requireStatus(t, request(a, "POST", path+"/xray", owner, ""), 204)
	finishX(nextX())
	r := request(a, "GET", path+"/xray/import", owner, "")
	requireStatus(t, r, 200)
	var data struct{ Subscription string }
	if err = json.Unmarshal(r.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	sub, err := url.Parse(data.Subscription)
	if err != nil {
		t.Fatal(err)
	}
	remove := path + "?local=true"
	badCSRF := owner
	badCSRF.csrf = ""
	requireStatus(t, request(a, "DELETE", remove, badCSRF, ""), 403)
	requireStatus(t, request(a, "DELETE", remove, other, ""), 404)
	requireStatus(t, request(a, "DELETE", path+"?local=false", owner, ""), 409)
	requireStatus(t, request(a, "GET", sub.Path, identity{}, ""), 200)

	// A second peer is being installed on both servers during deletion.
	keep := deviceFor(t, a, other, "Laptop")
	keepProfile := issueFor(t, a, other, keep)
	requireStatus(t, request(a, "POST", "/api/devices/"+keep+"/xray", other, ""), 204)
	oldX := nextX()
	old, err := a.db.Claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, err := a.db.Target(ctx, server)
	if err != nil {
		t.Fatal(err)
	}
	r = request(a, "DELETE", remove, admin, "")
	requireStatus(t, r, 202)
	if strings.TrimSpace(r.Body.String()) != `{"pending":true}` {
		t.Fatal("remote revocation must be reported as unconfirmed")
	}
	requireStatus(t, request(a, "GET", "/api/profiles/"+p.ID+"/download", admin, ""), 404)
	requireStatus(t, request(a, "GET", path+"/xray/import", owner, ""), 404)
	requireStatus(t, request(a, "GET", sub.Path, identity{}, ""), 404)
	requireStatus(t, request(a, "DELETE", remove, owner, ""), 404)
	var history bool
	err = a.db.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM traffic_totals WHERE device_id=$1 AND upload=100)
 AND EXISTS(SELECT 1 FROM traffic_samples WHERE device_id=$1 AND upload=100)
 AND EXISTS(SELECT 1 FROM audit_events WHERE resource_id=$1::uuid::text AND action='device.deleted' AND actor_id=$2)`, d, admin.user.ID).Scan(&history)
	if err != nil || !history {
		t.Fatal("lost original traffic or audit", err)
	}
	if err = a.db.Finish(ctx, old, before, ""); err != nil {
		t.Fatal(err)
	}
	finishX(oldX)
	cleanup := nextX()
	if cleanup.Revision <= oldX.Revision || len(cleanup.Clients) != 1 || cleanup.Clients[0].ID != keep {
		t.Fatal("stale Xray snapshot won or unrelated client lost")
	}
	finishX(cleanup)
	_, target := applyJob(t, a, w, "")
	payload := remote.payloads[len(remote.payloads)-1].Config
	if target.Generation <= before.Generation || strings.Contains(payload, p.PublicKey) || !strings.Contains(payload, keepProfile.PublicKey) {
		t.Fatal("stale AWG snapshot won or unrelated peer lost")
	}
	if fresh := deviceFor(t, a, owner, "Phone"); fresh == d {
		t.Fatal("device UUID reused")
	}
	// An Xray revocation that is already queued keeps its revision.
	keepPath := "/api/devices/" + keep
	requireStatus(t, request(a, "DELETE", keepPath+"/xray", other, ""), 204)
	revoking := nextX()
	requireStatus(t, request(a, "DELETE", keepPath+"?local=true", other, ""), 202)
	finishX(revoking)
	if _, err = a.db.XNext(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("unnecessary Xray restart", err)
	}
}

func TestLocalDeviceRemovalOffline(t *testing.T) {
	for _, recovery := range []string{"monitor", "check", "archive"} {
		t.Run(recovery, func(t *testing.T) {
			ctx := context.Background()
			a, admin, server, w, _ := vpnSetup(t)
			owner := account(t, a, "user")
			d := deviceFor(t, a, owner, "Phone")
			issueFor(t, a, owner, d)
			applyJob(t, a, w, "")
			path := "/api/devices/" + d
			failSync := func() {
				t.Helper()
				for i := 0; i < 3; i++ {
					if _, err := a.db.Pool.Exec(ctx, "UPDATE jobs SET run_after=now() WHERE status='queued'"); err != nil {
						t.Fatal(err)
					}
					j, err := a.db.Claim(ctx)
					if err != nil || j.Kind != "sync" {
						t.Fatal("missing sync", err)
					}
					if err = a.db.Finish(ctx, j, store.Target{}, "SSH connection failed"); err != nil {
						t.Fatal(err)
					}
				}
			}
			requireStatus(t, request(a, "POST", path+"/revoke", owner, ""), 202)
			failSync()
			requireStatus(t, request(a, "DELETE", path, owner, ""), 409)
			requireStatus(t, request(a, "DELETE", path+"?local=true", owner, ""), 202)
			failSync()
			if err := a.db.SaveObservation(ctx, server, telemetry.Sample{At: time.Now().Add(-time.Minute)}, "collection_failed"); err != nil {
				t.Fatal(err)
			}
			if _, err := a.db.Claim(ctx); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("offline VPS blocks the queue", err)
			}
			switch recovery {
			case "archive":
				if err := a.db.DeleteServer(ctx, admin.user, server); err != nil {
					t.Fatal(err)
				}
			case "check":
				requireStatus(t, request(a, "POST", "/api/admin/servers/"+server+"/check", admin, ""), 202)
				applyJob(t, a, w, "")
			case "monitor":
				if err := a.db.SaveObservation(ctx, server, telemetry.Sample{At: time.Now()}, ""); err != nil {
					t.Fatal(err)
				}
			}
			if recovery != "archive" {
				j, target := applyJob(t, a, w, "")
				if j.Kind != "sync" || len(target.Profiles) != 0 {
					t.Fatal("recovered VPS did not remove the device")
				}
			}
			var pending bool
			if err := a.db.Pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pending_device_removals)").Scan(&pending); err != nil || pending {
				t.Fatal("cleanup did not settle", err)
			}
		})
	}
}

func TestLocalDeviceRemovalGatewayAndArchived(t *testing.T) {
	a, admin, server, w, _ := vpnSetup(t)
	ctx := context.Background()
	body := `{"name":"Test LAN gateway","hostname":"192.168.50.10","router_ip":"192.168.50.1","client_cidrs":"192.168.50.0/24","ssh_port":22,"ssh_user":"root","ssh_auth_method":"password","password":"fixture","host_key_policy":"manual","host_key_fingerprint":"SHA256:` + strings.Repeat("A", 43) + `"}`
	r := request(a, "POST", "/api/admin/gateways", admin, body)
	requireStatus(t, r, 201)
	var g store.Gateway
	if err := json.Unmarshal(r.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(a, "DELETE", "/api/devices/"+g.DeviceID+"?local=true", admin, ""), 409)
	d := deviceFor(t, a, admin, "Phone")
	issueFor(t, a, admin, d)
	applyJob(t, a, w, "")
	if err := a.db.DeleteServer(ctx, admin.user, server); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(a, "DELETE", "/api/devices/"+d+"?local=true", admin, ""), 202)
	if _, err := a.db.Claim(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("attempt to contact archived server", err)
	}
	empty := deviceFor(t, a, admin, "Empty")
	requireStatus(t, request(a, "DELETE", "/api/devices/"+empty+"?local=true", admin, ""), 204)
}
