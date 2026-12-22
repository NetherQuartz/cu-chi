package httpapp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
)

func TestAdminMemoryCheck(t *testing.T) {
	a, admin, id, _, _ := vpnSetup(t)
	nonAdmin := account(t, a, "user")
	stale := admin
	stale.csrf = ""
	path := "/api/admin/servers/" + id
	check := func(who identity, body string, want int) string {
		t.Helper()
		res := request(a, "POST", path+"/memory-check", who, body)
		requireStatus(t, res, want)
		return res.Body.String()
	}
	calls := 0
	a.memoryProbe = func(ctx context.Context, c deployer.Credentials, server string) (deployer.MemoryReport, error) {
		calls++
		if server != id || c.Host != "192.0.2.10" || c.Fingerprint != "test" || string(c.Key) != "fake transport only" {
			t.Fatal("did not use the registered target")
		}
		if _, bounded := ctx.Deadline(); !bounded {
			t.Fatal("missing check deadline")
		}
		if calls == 2 {
			return deployer.MemoryReport{}, deployer.ErrHostKey
		}
		if calls == 3 {
			return deployer.MemoryReport{}, errors.New("private output")
		}
		return deployer.MemoryReport{Total: 2048}, nil
	}
	check(nonAdmin, "{}", 403)
	check(stale, "{}", 403)
	check(admin, `{"hostname":"192.0.2.20"}`, 400)
	check(admin, "{}", 404)
	requireStatus(t, request(a, "POST", path+"/xray", admin, hiddenSite), 204)
	check(admin, "{}", 404)
	ctx := context.Background()
	job, err := a.db.XNext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.db.XFinish(ctx, job, job.Domain, ""); err != nil {
		t.Fatal(err)
	}
	a.memoryBusy.Store(true)
	check(admin, "{}", 409)
	a.memoryBusy.Store(false)
	if calls != 0 {
		t.Fatal("unexpected SSH call")
	}
	var result deployer.MemoryReport
	body := check(admin, "{}", 200)
	if err = json.Unmarshal([]byte(body), &result); err != nil || result.Total != 2048 || strings.Contains(body, "fake transport") {
		t.Fatal("wrong response")
	}
	events, err := a.db.Events(ctx)
	if err != nil || len(events) == 0 || events[0].Action != "server.memory_check" || events[0].ResourceID != id {
		t.Fatal("missing audit", err)
	}
	check(admin, "{}", 409)
	if strings.Contains(check(admin, "{}", 502), "private output") {
		t.Fatal("leaked internal error")
	}
	if calls != 3 {
		t.Fatal("unexpected probe count", calls)
	}
}
