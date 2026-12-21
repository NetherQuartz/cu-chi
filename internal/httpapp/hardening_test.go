package httpapp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/store"
)

type fakeGuard struct {
	*fakeVPN
	policy  deployer.GuardPolicy
	current int
	failure error
}

func (g *fakeGuard) Harden(_ context.Context, c deployer.Credentials, p deployer.GuardPolicy) (string, error) {
	if string(c.Key) != "fake transport only" || c.Fingerprint != "test" {
		return "", errors.New("bad credentials")
	}
	g.policy, g.current = p, c.Port
	if g.failure != nil {
		return "", g.failure
	}
	if p.RestrictSSH {
		return "192.0.2.17", nil
	}
	return "", nil
}

func TestHardeningLifecycle(t *testing.T) {
	a, admin, id, w, remote := vpnSetup(t)
	ctx := context.Background()
	g := &fakeGuard{fakeVPN: remote}
	w.Remote = g
	user := account(t, a, "user")
	path := "/api/admin/servers/" + id
	route := path + "/hardening"
	submit := func(body string, status int) {
		t.Helper()
		requireStatus(t, request(a, "POST", route, admin, body), status)
	}
	get := func() store.Server {
		t.Helper()
		r := request(a, "GET", "/api/admin/servers", admin, "")
		requireStatus(t, r, 200)
		var rows []store.Server
		if json.Unmarshal(r.Body.Bytes(), &rows) != nil || len(rows) != 1 {
			t.Fatalf("invalid server list: %s", r.Body.String())
		}
		return rows[0]
	}
	apply := func() {
		t.Helper()
		if err := w.HardenNext(ctx); err != nil {
			t.Fatal(err)
		}
	}
	policy := `{"edit_revision":1,"enabled":true,"confirm":true,"restrict_ssh":true,"ssh_port":22212,"awg_port":51820,"xray":false}`
	requireStatus(t, request(a, "POST", route, user, policy), 403)
	requireStatus(t, request(a, "POST", route, identity{}, policy), 401)
	for _, bad := range []string{"0", "80", "443", "65536"} {
		submit(strings.Replace(policy, "22212", bad, 1), 400)
	}
	submit(strings.Replace(policy, `"confirm":true`, `"confirm":false`, 1), 400)
	submit(strings.Replace(policy, "51820", "51821", 1), 409)
	submit(strings.Replace(policy, `"xray":false`, `"xray":true`, 1), 409)
	submit(policy, 202)
	submit(policy, 409)
	requireStatus(t, request(a, "DELETE", path, admin, ""), 409)
	requireStatus(t, request(a, "POST", path+"/xray", admin, ""), 409)
	if s := get(); s.HardeningEnabled || s.SSHPort != 22 || s.HardeningState != "queued" {
		t.Fatal("unconfirmed change reported as applied")
	}
	// A restarted worker must use the same operation token for receipt recovery.
	interrupted, err := a.db.NextHardening(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.CreateServer(ctx, admin.user, store.Server{ID: cryptobox.ID(), Hostname: "192.0.2.10", SSHPort: 22212}, []byte("test")); !errors.Is(err, store.ErrGuardPort) {
		t.Fatalf("pending SSH port reservation: %v", err)
	}
	apply()
	if g.policy.Operation != interrupted.Operation || g.policy.OriginalPort != 22 || g.policy.Port != 22212 || g.policy.WasEnabled || !g.policy.Enabled || g.policy.Xray || g.policy.AWGPort != 51820 || g.current != 22 {
		t.Fatalf("unexpected policy: %+v", g.policy)
	}
	if s := get(); !s.HardeningEnabled || s.SSHPort != 22212 || s.EditRevision != 2 || s.HardeningSource != "192.0.2.17" || s.HardeningState != "ready" || s.HardeningOriginalPort != 22 {
		t.Fatalf("bad applied state: %+v", s)
	}
	if err = a.db.FinishHardening(ctx, interrupted, "", "late result"); err == nil {
		t.Fatal("stale receipt accepted")
	}
	submit(policy, 409)
	if err = a.db.EditServer(ctx, admin.user, store.Server{ID: id, EditRevision: 2, SSHPort: 25}, nil); !errors.Is(err, store.ErrGuarded) {
		t.Fatal("protected port change accepted", err)
	}
	requireStatus(t, request(a, "POST", path+"/xray", admin, ""), 409)
	requireStatus(t, request(a, "POST", path+"/deploy", admin, `{"endpoint":"vpn.example","port":51820}`), 202)
	applyJob(t, a, w, "")
	policy2 := `{"edit_revision":2,"enabled":true,"confirm":true,"ssh_port":23456,"awg_port":51820}`
	submit(policy2, 202)
	g.failure = deployer.ErrGuardProbe
	apply()
	if s := get(); s.HardeningState != "failed" || s.HardeningError == "" || s.SSHPort != 22212 || s.EditRevision != 2 || s.HardeningSource != "192.0.2.17" {
		t.Fatalf("failed operation changed confirmed state: %+v", s)
	}
	submit(policy2, 202)
	g.failure = nil
	apply()
	if !g.policy.WasEnabled || g.policy.PreviousSource != "192.0.2.17" || g.current != 22212 || g.policy.OriginalPort != 22 {
		t.Fatal("previous SSH policy not retained")
	}
	if s := get(); s.HardeningSource != "" || s.HardeningError != "" || s.SSHPort != 23456 {
		t.Fatal("retry not applied")
	}
	submit(`{"edit_revision":3,"enabled":false,"confirm":true}`, 202)
	apply()
	if g.policy.Enabled || g.policy.Port != 22 || g.current != 23456 {
		t.Fatal("disable did not restore original port")
	}
	if s := get(); s.HardeningEnabled || s.SSHPort != 22 || s.EditRevision != 4 || s.VPNState != "ready" {
		t.Fatal("disable affected VPN or SSH")
	}
	events := request(a, "GET", "/api/admin/events", admin, "").Body.String()
	for _, action := range []string{"server.hardening_requested", "server.hardened", "server.hardening_failed", "server.hardening_disabled"} {
		if !strings.Contains(events, action) {
			t.Fatal("missing audit event", action)
		}
	}
	if strings.Contains(events, "192.0.2.17") {
		t.Fatal("source IP in audit log")
	}
	requireStatus(t, request(a, "POST", path+"/xray", admin, ""), 204)
	requireStatus(t, request(a, "DELETE", path, admin, ""), 204)
	submit(policy, 404)
}

func TestHardeningXrayOnly(t *testing.T) {
	a := testApp(t)
	admin := account(t, a, "admin")
	id := cryptobox.ID()
	ctx := context.Background()
	_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: id, Name: "Private", Hostname: "192.0.2.4", SSHPort: 2222, SSHUser: "root", Fingerprint: "test"}, a.box.Seal([]byte("fixture"), "server:"+id))
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/servers/" + id
	policy := `{"edit_revision":1,"enabled":true,"confirm":true,"ssh_port":2222,"xray":true}`
	requireStatus(t, request(a, "POST", path+"/hardening", admin, policy), 409)
	requireStatus(t, request(a, "POST", path+"/xray", admin, ""), 204)
	requireStatus(t, request(a, "POST", path+"/hardening", admin, policy), 202)
	j, err := a.db.NextHardening(ctx)
	if err != nil || !j.Xray || j.AWGPort != 0 || j.OriginalPort != 2222 {
		t.Fatalf("Xray-only policy: %+v %v", j, err)
	}
	if _, err = a.db.QueueServer(ctx, admin.user, id, "deploy", "vpn.example", 51820, []byte("test")); !errors.Is(err, store.ErrGuarded) {
		t.Fatalf("first AWG deployment allowed: %v", err)
	}
	if err = a.db.FinishHardening(ctx, j, "", ""); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(a, "POST", path+"/xray", admin, ""), 204)
}
