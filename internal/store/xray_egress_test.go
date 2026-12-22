package store

import (
	"context"
	"errors"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
)

func TestXrayEgressRevisionFencing(t *testing.T) {
	ctx := context.Background()
	db := &Store{isolatedStorePool(t)}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(db.migrate(ctx))
	admin, err := db.UpsertUser(ctx, "test", "admin", "admin", "admin")
	check(err)
	id := cryptobox.ID()
	_, err = db.CreateServer(ctx, admin, Server{ID: id, Hostname: "192.0.2.10", SSHPort: 22,
		Name: "Mixed", SSHUser: "root", Fingerprint: "test"}, []byte("fixture"))
	check(err)
	_, err = db.Pool.Exec(ctx, "UPDATE servers SET vpn_state='ready' WHERE id=$1", id)
	check(err)
	check(db.XDeployConfigured(ctx, admin, id, []byte("fixture"), "test", "test",
		XDeployment{Transport: "xhttp", Domain: "site.example"}))
	next := func(mode string) XWork {
		t.Helper()
		job, err := db.XNext(ctx)
		if err != nil || job.EgressMode != mode {
			t.Fatalf("want work for %s, got %q (%v)", mode, job.EgressMode, err)
		}
		return job
	}
	state := func(desired, applied, failure string, rev int64) {
		t.Helper()
		nodes, err := db.XNodes(ctx)
		check(err)
		if len(nodes) != 1 || nodes[0].EgressMode != desired || nodes[0].AppliedEgressMode != applied ||
			nodes[0].Error != failure || nodes[0].Applied != rev {
			t.Fatalf("unexpected Xray state: %+v", nodes)
		}
	}
	awgBlocked := func() {
		t.Helper()
		if _, err := db.QueueEgress(ctx, admin, id, "warp"); !errors.Is(err, ErrConflict) {
			t.Fatalf("AWG must not share an active or unconfirmed WARP registration: %v", err)
		}
	}

	initial := next("direct")
	check(db.XFinish(ctx, initial, initial.Domain, ""))
	check(db.XPublish(ctx, id, true))
	check(db.QueueXrayEgress(ctx, admin, id, "warp"))
	trial := next("warp")
	check(db.XFinish(ctx, trial, "", "warp_registration_failed"))
	state("direct", "direct", "warp_registration_failed", initial.Revision)
	device, err := db.CreateDevice(ctx, admin, "Phone", "android")
	check(err)
	check(db.XChange(ctx, admin, device.ID, true, []byte("fixture"), "test"))
	grant := next("direct")
	check(db.XFinish(ctx, grant, grant.Domain, ""))
	nodes, err := db.XNodes(ctx)
	check(err)
	if len(grant.Clients) != 1 || nodes[0].EgressError != "warp_registration_failed" || nodes[0].Error != "" {
		t.Fatal("a failed trial blocked a user change or lost its failure reason")
	}

	check(db.QueueXrayEgress(ctx, admin, id, "warp"))
	warp := next("warp")
	check(db.QueueXrayEgress(ctx, admin, id, "direct"))
	awgBlocked()
	// A late success is useful information, but cannot undo the newer request.
	check(db.XFinish(ctx, warp, warp.Domain, ""))
	state("direct", "warp", "", warp.Revision)
	awgBlocked()
	direct := next("direct")
	check(db.XFinish(ctx, direct, "", "SSH connection failed"))
	check(db.XFinish(ctx, warp, warp.Domain, ""))
	state("direct", "warp", "SSH connection failed", warp.Revision)
	check(db.QueueXrayEgress(ctx, admin, id, "direct"))
	retry := next("direct")
	check(db.XFinish(ctx, retry, retry.Domain, ""))
	check(db.XFinish(ctx, direct, "", "late failure"))
	check(db.XFinish(ctx, warp, warp.Domain, ""))
	state("direct", "direct", "", retry.Revision)

	// A worker can disappear after applying the first WARP revision. A
	// failed second attempt cannot guarantee that direct is still in effect.
	check(db.QueueXrayEgress(ctx, admin, id, "warp"))
	lost := next("warp")
	recovered := next("warp")
	if recovered.Revision != lost.Revision {
		t.Fatal("restart changed the revision")
	}
	check(db.XFinish(ctx, recovered, "", "warp_egress_failed"))
	check(db.XFinish(ctx, lost, "", "warp_configuration_invalid"))
	state("warp", "direct", "warp_egress_failed", retry.Revision)
	check(db.QueueXrayEgress(ctx, admin, id, "direct"))
	awgBlocked()
	reset := next("direct")
	check(db.XFinish(ctx, reset, reset.Domain, ""))
	check(db.XFinish(ctx, lost, lost.Domain, ""))
	state("direct", "direct", "", reset.Revision)
	_, err = db.QueueEgress(ctx, admin, id, "warp")
	check(err)
	if err = db.QueueXrayEgress(ctx, admin, id, "warp"); !errors.Is(err, ErrConflict) {
		t.Fatalf("XHTTP must wait for AWG to release WARP: %v", err)
	}
}
