package httpapp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/NetherQuartz/cu-chi/internal/xray"
	"github.com/jackc/pgx/v5"
)

func TestGatewayXrayIsolationAndSwitch(t *testing.T) {
	a, admin, _, worker, _ := vpnSetup(t)
	ctx := context.Background()
	normal := account(t, a, "user")
	a.cfg.GatewayImage = "ghcr.io/netherquartz/cu-chi-gateway@sha256:" + strings.Repeat("b", 64)
	worker.GatewayImage = a.cfg.GatewayImage
	body := `{"name":"Test LAN gateway","hostname":"192.168.50.10","router_ip":"192.168.50.1","ssh_port":22,"ssh_user":"root","ssh_auth_method":"password","password":" private fixture ","host_key_policy":"manual","host_key_fingerprint":"SHA256:` + strings.Repeat("A", 43) + `"}`
	r := request(a, "POST", "/api/admin/gateways", admin, body)
	requireStatus(t, r, 201)
	var g store.Gateway
	if err := json.Unmarshal(r.Body.Bytes(), &g); err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/gateways/" + g.ID
	download := request(a, "GET", path+"/keenetic.conf", admin, "")
	requireStatus(t, download, 200)
	remote := &fakeGateway{}
	xserver := func(name, host, options string) string {
		t.Helper()
		id := cryptobox.ID()
		_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: id, Name: name, Hostname: host, SSHPort: 22, SSHUser: "root", Fingerprint: "test"}, a.box.Seal([]byte("test"), "server:"+id))
		if err != nil {
			t.Fatal(err)
		}
		requireStatus(t, request(a, "POST", "/api/admin/servers/"+id+"/xray", admin, options), 204)
		return id
	}
	finishNode := func(id string, hasPeer bool) string {
		t.Helper()
		job, err := a.db.XNext(ctx)
		if err != nil || job.ID != id || len(job.Clients) > 1 || (len(job.Clients) == 1) != hasPeer {
			t.Fatalf("unexpected node or gateway grant: %v", err)
		}
		if err = a.db.XFinish(ctx, job, "site.example", ""); err != nil {
			t.Fatal(err)
		}
		if !hasPeer {
			return ""
		}
		if job.Clients[0].ID != g.DeviceID {
			t.Fatal("wrong gateway granted")
		}
		seed, err := a.box.Open(job.Clients[0].Secret, "xray-device:"+g.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		return xray.ClientID(seed, id)
	}
	opt := func(server string) string { return `{"xray_server_id":"` + server + `"}` }
	site := xserver("Site", "192.0.2.11", hiddenSite)
	requireStatus(t, request(a, "POST", path+"/deploy", normal, opt(site)), 403)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, `{"xray_server_id":"bad"}`), 400)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(site)), 409)
	finishNode(site, false)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(site)), 409)
	if err := a.db.XPublish(ctx, site, true); err != nil {
		t.Fatal(err)
	}
	reality := xserver("Second", "192.0.2.12", "")
	finishNode(reality, false)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(site)), 202)
	if _, err := a.db.ClaimGateway(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("claimed before grant was applied", err)
	}
	id := finishNode(site, true)
	if _, err := a.db.XNext(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("unrelated server was rewritten", err)
	}
	if _, err := a.db.XSecret(ctx, admin.user, g.DeviceID, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("gateway got a subscription", err)
	}
	check := func(server, transport, clientID string) {
		t.Helper()
		job, err := a.db.ClaimGateway(ctx)
		if err != nil || job.DesiredXrayID != server {
			t.Fatal("gateway claim", err)
		}
		if server != "" {
			if err = a.db.DeleteServer(ctx, admin.user, server); !errors.Is(err, store.ErrServerBusy) {
				t.Fatal("removed in-flight node", err)
			}
		}
		if err = worker.ExecuteGateway(ctx, remote, job); err != nil {
			t.Fatal(err)
		}
		if server != "" {
			var p xray.GatewayProfile
			if err = json.Unmarshal([]byte(remote.payload.Uplink), &p); err != nil || p.Transport != transport || p.ID != clientID {
				t.Fatal("wrong gateway credential")
			}
		}
		if err = a.db.FinishGateway(ctx, job, ""); err != nil {
			t.Fatal(err)
		}
		state, err := a.db.Gateway(ctx, g.ID)
		if err != nil || state.State != "ready" || state.AppliedXrayID != server || state.AppliedServerName == "" || (server != "") != (state.AppliedProfileID == "") {
			t.Fatal("wrong applied uplink", err)
		}
		again := request(a, "GET", path+"/keenetic.conf", admin, "")
		if again.Body.String() != download.Body.String() {
			t.Fatal("changed LAN config")
		}
		list := request(a, "GET", "/api/admin/gateways", admin, "")
		requireStatus(t, list, 200)
		if clientID != "" && strings.Contains(list.Body.String(), clientID) {
			t.Fatal("client secret leaked")
		}
	}
	check(site, "xhttp", id)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(site)), 202)
	if _, err := a.db.XNext(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("retry rotated credential", err)
	}
	check(site, "xhttp", id)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(reality)), 202)
	// Failed probes never retire the previously confirmed XHTTP grant.
	finishNode(reality, true)
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := a.db.Pool.Exec(ctx, `UPDATE gateways SET run_after=now() WHERE id=$1`, g.ID); err != nil {
			t.Fatal(err)
		}
		job, err := a.db.ClaimGateway(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = a.db.FinishGateway(ctx, job, "gateway_dns_failed"); err != nil {
			t.Fatal(err)
		}
	}
	failed, err := a.db.Gateway(ctx, g.ID)
	if err != nil || failed.State != "failed" || failed.AppliedXrayID != site {
		t.Fatal("failed switch lost prior Xray exit", err)
	}
	finishNode(reality, false)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(site)), 202)
	check(site, "xhttp", id)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(reality)), 202)
	check(reality, "reality", finishNode(reality, true))
	finishNode(site, false)
	issueFor(t, a, admin, g.DeviceID)
	applyJob(t, a, worker, "")
	requireStatus(t, request(a, "POST", path+"/deploy", admin, ""), 202)
	check("", "", "")
	finishNode(reality, false)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, opt(site)), 202)
	if err := a.db.DeleteServer(ctx, admin.user, site); err != nil {
		t.Fatal(err)
	}
	state, err := a.db.Gateway(ctx, g.ID)
	if err != nil || state.State != "ready" || state.AppliedProfileID == "" || state.DesiredXrayID != "" {
		t.Fatal("archiving queued node lost prior AWG state", err)
	}
}
