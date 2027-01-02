package httpapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/NetherQuartz/cu-chi/internal/worker"
	"github.com/NetherQuartz/cu-chi/internal/xray"
	"github.com/jackc/pgx/v5"
)

func exitFixture(t *testing.T, a *App, admin identity, w *worker.Worker, suffix int) string {
	t.Helper()
	pin := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("x", 31) + string(rune('A'+suffix))))
	in := fmt.Sprintf(`{"outbound":true,"name":"Exit %d","hostname":"198.51.100.%d","ssh_port":22,"ssh_user":"root","host_key_fingerprint":"SHA256:%s","ssh_auth_method":"password","password":"fixture"}`, suffix, suffix, pin)
	r := request(a, "POST", "/api/admin/servers", admin, in)
	requireStatus(t, r, 201)
	var s store.Server
	if json.Unmarshal(r.Body.Bytes(), &s) != nil || s.Outbound == nil || s.Outbound.State != "new" {
		t.Fatal("missing dedicated exit")
	}
	uri := "/api/admin/servers/" + s.ID
	requireStatus(t, request(a, "POST", uri+"/outbound", admin, ""), 409)
	requireStatus(t, request(a, "POST", uri+"/check", admin, ""), 202)
	applyJob(t, a, w, "")
	requireStatus(t, request(a, "POST", uri+"/outbound", admin, ""), 202)
	return s.ID
}

func confirmExit(t *testing.T, a *App, id string, peers int) store.OutboundWork {
	t.Helper()
	ctx := context.Background()
	j, e := a.db.NextOutbound(ctx)
	if e != nil || j.ID != id || len(j.Peers) != peers {
		t.Fatal("wrong exit snapshot", len(j.Peers), e)
	}
	if e = a.db.FinishOutbound(ctx, j, ""); e != nil {
		t.Fatal(e)
	}
	return j
}
func exitBody(id string) string { return `{"mode":"outbound","outbound_id":"` + id + `"}` }

func TestOutboundLifecycleAndHardening(t *testing.T) {
	a, admin, id, w, remote := vpnSetup(t)
	ctx := context.Background()
	user := account(t, a, "user")
	entry := "/api/admin/servers/" + id
	dev := deviceFor(t, a, user, "mobile")
	p := issueFor(t, a, user, dev)
	applyJob(t, a, w, "")
	profile := "/api/profiles/" + p.ID + "/download"
	before := request(a, "GET", profile, user, "")
	requireStatus(t, before, 200)
	exit := exitFixture(t, a, admin, w, 2)
	path := "/api/admin/servers/" + exit
	submit := func(body string, status int) {
		t.Helper()
		requireStatus(t, request(a, "POST", entry+"/egress", admin, body), status)
	}
	noCSRF := admin
	noCSRF.csrf = ""
	requireStatus(t, request(a, "POST", path+"/outbound", noCSRF, ""), 403)
	requireStatus(t, request(a, "POST", path+"/outbound", user, ""), 403)
	requireStatus(t, request(a, "POST", path+"/xray", admin, ""), 409)
	requireStatus(t, request(a, "POST", path+"/default", admin, ""), 409)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, `{"endpoint":"test.example","port":51820}`), 409)
	requireStatus(t, request(a, "POST", entry+"/outbound", admin, ""), 409)
	submit(exitBody(exit), 409)
	submit(exitBody(id), 400)
	submit(`{"mode":"outbound"}`, 400)
	submit(`{"mode":"direct","outbound_id":"`+exit+`"}`, 400)
	first := confirmExit(t, a, exit, 0)
	policy := `{"edit_revision":1,"enabled":true,"confirm":true,"restrict_ssh":true,"ssh_port":22019,"awg_port":51820,"xray":false}`
	requireStatus(t, request(a, "POST", path+"/hardening", admin, strings.Replace(policy, "51820", "0", 1)), 409)
	requireStatus(t, request(a, "POST", path+"/hardening", admin, policy), 202)
	submit(exitBody(exit), 409)
	h, err := a.db.NextHardening(ctx)
	if err != nil || h.AWGPort != 51820 || h.Xray || !h.RestrictSSH {
		t.Fatal("exit guard lost UDP or exposed extra ports", err)
	}
	if err = a.db.FinishHardening(ctx, h, "192.0.2.5", ""); err != nil {
		t.Fatal(err)
	}
	submit(exitBody(exit), 202)
	requireStatus(t, request(a, "DELETE", path, admin, ""), 409)
	if _, err = a.db.Claim(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("entry claimed before exit", err)
	}
	ready := confirmExit(t, a, exit, 1)
	if string(ready.Encrypted) != string(first.Encrypted) {
		t.Fatal("exit identity rotated")
	}
	_, target := applyJob(t, a, w, "")
	payload := remote.payloads[len(remote.payloads)-1]
	if target.AppliedEgressMode != "direct" || payload.OutboundIP != "198.51.100.2" || payload.WarpAddress != ready.Peers[0].Address || !strings.Contains(payload.WarpConfig, "198.51.100.2:51820") {
		t.Fatal("incorrect peer")
	}
	if err = a.db.SaveProbe(ctx, id, target.Generation, time.Now(), "ok"); err != nil {
		t.Fatal(err)
	}
	nodes, err := a.db.Servers(ctx)
	if err != nil || len(nodes) != 2 || nodes[0].Outbound == nil || nodes[0].Outbound.Links != 1 || !nodes[0].HardeningEnabled || nodes[0].SSHPort != 22019 || nodes[1].AppliedOutboundID != exit || nodes[1].OutboundHealth == nil || nodes[1].OutboundHealth.Result != "ok" {
		t.Fatal("wrong exit status", err)
	}
	requireStatus(t, request(a, "DELETE", path, admin, ""), 409)
	requireStatus(t, request(a, "POST", path+"/outbound", admin, ""), 202)
	confirmExit(t, a, exit, 1)
	if download := request(a, "GET", profile, user, ""); download.Body.String() != before.Body.String() {
		t.Fatal("client config changed")
	}
	exit2 := exitFixture(t, a, admin, w, 3)
	confirmExit(t, a, exit2, 0)
	submit(exitBody(exit2), 202)
	confirmExit(t, a, exit2, 1)
	remote.fail = true
	applyJob(t, a, w, "test VPS offline")
	remote.fail = false
	current, e := a.db.Target(ctx, id)
	if e != nil || current.OutboundID != exit2 || current.AppliedOutboundID != exit {
		t.Fatal("confused desired and applied exit", e)
	}
	requireStatus(t, request(a, "DELETE", path, admin, ""), 409)
	if _, err = a.db.Pool.Exec(ctx, "UPDATE jobs SET run_after=now() WHERE server_id=$1", id); err != nil {
		t.Fatal(err)
	}
	applyJob(t, a, w, "")
	confirmExit(t, a, exit, 0)
	requireStatus(t, request(a, "DELETE", path, admin, ""), 204)
	requireStatus(t, request(a, "DELETE", entry, admin, ""), 204)
	confirmExit(t, a, exit2, 0)
}

type testExitRemote struct {
	*fakeVPN
	exit  chan deployer.OutboundPayload
	route chan egress.Config
}

func (f *testExitRemote) ApplyOutbound(_ context.Context, _ deployer.Credentials, p deployer.OutboundPayload) error {
	f.exit <- p
	return nil
}
func (f *testExitRemote) ApplyXray(context.Context, deployer.Credentials, string, int64, xray.Identity, string, []string, string) (string, error) {
	return "www.example.com", nil
}
func (f *testExitRemote) ApplyXrayOutbound(_ context.Context, _ deployer.Credentials, _ string, _ int64, _ xray.Identity, _ string, _ []string, _ string, c *egress.Config) (string, error) {
	f.route <- *c
	return "www.example.com", nil
}
func (f *testExitRemote) ApplyXHTTP(_ context.Context, _ deployer.Credentials, _ string, _ int64, _ xray.Identity, domain string, _ []string, _ string, _ bool, c *egress.Config) (string, error) {
	f.route <- *c
	return domain, nil
}

func TestOutboundBothProtocols(t *testing.T) {
	for _, transport := range []string{"xhttp", "reality"} {
		t.Run(transport, func(t *testing.T) {
			a, admin, id, w, base := vpnSetup(t)
			ctx := context.Background()
			family := account(t, a, "user")
			exit := exitFixture(t, a, admin, w, 6)
			confirmExit(t, a, exit, 0)
			opt := store.XDeployment{Transport: transport}
			if transport == "xhttp" {
				opt.Domain = "test.example"
			}
			key := xray.Generate()
			raw, _ := json.Marshal(key)
			if err := a.db.XDeployConfigured(ctx, admin.user, id, a.box.Seal(raw, "xray-server:"+id), key.Public, key.Short, opt); err != nil {
				t.Fatal(err)
			}
			device := deviceFor(t, a, family, "laptop")
			uri := "/api/devices/" + device + "/xray"
			job, err := a.db.XNext(ctx)
			if err != nil {
				t.Fatal(err)
			}
			sni := "www.example.com"
			if opt.Domain != "" {
				sni = opt.Domain
			}
			if err = a.db.XFinish(ctx, job, sni, ""); err != nil {
				t.Fatal(err)
			}
			if err = a.db.XPublish(ctx, id, true); err != nil {
				t.Fatal(err)
			}
			requireStatus(t, request(a, "POST", uri, family, ""), 204)
			job, err = a.db.XNext(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err = a.db.XFinish(ctx, job, sni, ""); err != nil {
				t.Fatal(err)
			}
			before := request(a, "GET", uri+"/import", family, "")
			requireStatus(t, before, 200)
			entry := "/api/admin/servers/" + id
			requireStatus(t, request(a, "POST", entry+"/xray/egress", family, exitBody(exit)), 403)
			requireStatus(t, request(a, "POST", entry+"/xray/egress", admin, exitBody(exit)), 202)
			requireStatus(t, request(a, "POST", entry+"/egress", admin, exitBody(exit)), 202)
			if _, err = a.db.XNext(ctx); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("Xray claimed before exit", err)
			}
			rem := &testExitRemote{base, make(chan deployer.OutboundPayload, 3), make(chan egress.Config, 3)}
			w.Remote = rem
			run, cancel := context.WithTimeout(ctx, 10*time.Second)
			done := make(chan struct{})
			go func() { defer close(done); w.Run(run) }()
			defer func() { cancel(); <-done }()
			var x egress.Config
			select {
			case x = <-rem.route:
			case <-run.Done():
				t.Fatal("worker never applied Xray")
			}
			var installed deployer.OutboundPayload
			select {
			case installed = <-rem.exit:
			case <-run.Done():
				t.Fatal("no exit installation")
			}
			if len(installed.Peers) != 2 || installed.Peers[0].PublicKey == installed.Peers[1].PublicKey || installed.Peers[0].Address == installed.Peers[1].Address || x.OutboundIP != installed.PublicIP {
				t.Fatal("shared/invalid peers")
			}
			var probe store.XrayWarpTarget
			for run.Err() == nil {
				probe, err = a.db.NextXrayWarpProbe(ctx)
				if err == nil {
					break
				}
				if !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			cancel()
			<-done
			if probe.OutboundID != exit || probe.IP != installed.PublicIP {
				t.Fatal("wrong probe")
			}
			payload := rem.payloads[len(rem.payloads)-1]
			if payload.WarpConfig == x.WireGuard || payload.WarpAddress == x.Address {
				t.Fatal("entry identity reused")
			}
			if after := request(a, "GET", uri+"/import", family, ""); after.Body.String() != before.Body.String() {
				t.Fatal("Xray import changed")
			}
			if body := request(a, "GET", "/api/admin/servers", admin, "").Body.String(); strings.Contains(body, installed.PrivateKey) || strings.Contains(body, "encrypted_key") {
				t.Fatal("exit secret in inventory")
			}
			for _, i := range []identity{admin, family} {
				requireStatus(t, request(a, "POST", "/api/push/subscription", i, pushBody("https://fcm.googleapis.com/fcm/send/"+i.user.ID)), 204)
			}
			for i := range 3 {
				if err = a.db.SaveXrayWarpProbe(ctx, probe, time.Now().Add(time.Duration(i)*time.Second), "data"); err != nil {
					t.Fatal(err)
				}
			}
			nodes, err := a.db.XNodes(ctx)
			if err != nil || len(nodes) != 1 || nodes[0].OutboundHealth == nil || nodes[0].OutboundHealth.Result != "data" {
				t.Fatal("exit health", err)
			}
			if _, err = a.db.Pool.Exec(ctx, "UPDATE notifications SET read_at=now() WHERE kind<>'warp_offline'"); err != nil {
				t.Fatal(err)
			}
			if err = a.db.QueuePush(ctx); err != nil {
				t.Fatal(err)
			}
			alert, err := a.db.ClaimPush(ctx)
			if err != nil || !alert.Eligible || alert.Operation != "outbound_xray" {
				t.Fatal("missing outbound admin push", err)
			}
			if _, err = a.db.ClaimPush(ctx); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("unexpected second push", err)
			}
			if _, err = a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("scheduled Cloudflare recovery on own exit", err)
			}
			if transport == "xhttp" {
				requireStatus(t, request(a, "POST", entry+"/xray/egress", admin, `{"mode":"warp","accept_terms":true}`), 202)
				j, e := a.db.XNext(ctx)
				if e != nil {
					t.Fatal(e)
				}
				if e = a.db.XFinish(ctx, j, "", "warp_egress_failed"); e != nil {
					t.Fatal(e)
				}
				restored, e := a.db.XNodes(ctx)
				if e != nil || len(restored) != 1 || restored[0].EgressMode != "outbound" || restored[0].OutboundID != exit || restored[0].EgressError != "warp_egress_failed" {
					t.Fatal("lost old exit on failed WARP trial", e)
				}
			}
			requireStatus(t, request(a, "POST", entry+"/xray/egress", admin, `{"mode":"direct"}`), 202)
			j, err := a.db.XNext(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err = a.db.XFinish(ctx, j, sni, ""); err != nil {
				t.Fatal(err)
			}
			confirmExit(t, a, exit, 1)
		})
	}
}
