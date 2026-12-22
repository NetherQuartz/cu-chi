package httpapp

import (
	"context"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/store"
)

func TestPendingOnOldDefaultDoesNotBlockReplacement(t *testing.T) {
	a, admin, old, w, _ := vpnSetup(t)
	ctx := context.Background()
	user := account(t, a, "user")
	device := deviceFor(t, a, user, "Tablet")
	replacement := cryptobox.ID()
	_, err := a.db.CreateServer(ctx, admin.user, store.Server{ID: replacement, Name: "Replacement", Hostname: "192.0.2.21", SSHPort: 22, SSHUser: "root", Fingerprint: "test"}, a.box.Seal([]byte("test"), "server:"+replacement))
	if err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(a, "POST", "/api/admin/servers/"+replacement+"/deploy", admin, `{"endpoint":"second.example","port":51820}`), 202)
	applyJob(t, a, w, "")
	before := issueFor(t, a, user, device)
	j, err := a.db.Claim(ctx)
	if err != nil || j.ServerID != old {
		t.Fatal(j, err)
	}
	stale, err := a.db.Target(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/devices/" + device + "/profiles"
	requireStatus(t, request(a, "POST", path, user, ""), 409)
	requireStatus(t, request(a, "POST", "/api/admin/servers/"+replacement+"/default", admin, ""), 204)
	after := issueFor(t, a, user, device)
	requireStatus(t, request(a, "POST", path, user, ""), 409)
	// A late result on the old server must not reactivate the abandoned profile.
	if err = a.db.Finish(ctx, j, stale, ""); err != nil {
		t.Fatal(err)
	}
	waiting, err := a.db.Profiles(ctx, user.user)
	if err != nil || len(waiting) != 2 || waiting[0].ID != after.ID || waiting[0].ServerID != replacement || !waiting[0].Desired || waiting[1].ID != before.ID || waiting[1].Desired || waiting[1].State != "revoking" {
		t.Fatalf("incorrect migration state, count=%d, err=%v", len(waiting), err)
	}
	for range 2 {
		applyJob(t, a, w, "")
	}
	requireStatus(t, request(a, "GET", "/api/profiles/"+after.ID+"/download", user, ""), 200)
	requireStatus(t, request(a, "GET", "/api/profiles/"+before.ID+"/download", user, ""), 404)
}
