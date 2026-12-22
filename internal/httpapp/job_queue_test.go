package httpapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/NetherQuartz/cu-chi/internal/worker"
	"github.com/jackc/pgx/v5"
)

func replaceAWGServer(t *testing.T, a *App, admin identity, w *worker.Worker) {
	t.Helper()
	id := cryptobox.ID()
	_, err := a.db.CreateServer(context.Background(), admin.user, store.Server{ID: id, Name: "Replacement", Hostname: "192.0.2.23", SSHPort: 22, SSHUser: "root", Fingerprint: "test"}, a.box.Seal([]byte("test"), "server:"+id))
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/servers/" + id
	requireStatus(t, request(a, "POST", path+"/deploy", admin, `{"endpoint":"second.example","port":51820}`), 202)
	applyJob(t, a, w, "")
	requireStatus(t, request(a, "POST", path+"/default", admin, ""), 204)
}

// Run the replacement independently while exhausting old-server retries.
func drainFailedServer(t *testing.T, a *App, w *worker.Worker, old, reason string) {
	t.Helper()
	ctx := context.Background()
	for range 6 {
		if _, err := a.db.Pool.Exec(ctx, "UPDATE jobs SET run_after=now() WHERE status='queued'"); err != nil {
			t.Fatal(err)
		}
		j, err := a.db.Claim(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		target, err := a.db.Target(ctx, j.ServerID)
		if err != nil {
			t.Fatal(err)
		}
		failure := reason
		if j.ServerID != old {
			failure = ""
			if err = w.Execute(ctx, j, target); err != nil {
				t.Fatal(err)
			}
		}
		if err = a.db.Finish(ctx, j, target, failure); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("queue did not settle")
}

func TestMigrationNoticesWithUnrelatedFailures(t *testing.T) {
	a, admin, old, w, _ := vpnSetup(t)
	ctx := context.Background()
	owner, other := account(t, a, "user"), account(t, a, "user")
	reasons := []string{"SSH connection failed", "SSH operation timed out or cancelled", "SSH authentication or handshake failed", "SSH session failed", deployer.ErrHostKey.Error(), "runtime_start_failed"}
	devices := make([]string, len(reasons))
	for i := range devices {
		devices[i] = deviceFor(t, a, owner, fmt.Sprintf("Phone %d", i))
		issueFor(t, a, owner, devices[i])
	}
	revoke := []string{deviceFor(t, a, other, "Tablet"), deviceFor(t, a, other, "Laptop")}
	for _, id := range revoke {
		issueFor(t, a, other, id)
	}
	applyJob(t, a, w, "")
	// The former VPS already has failed installations and explicit
	// revocations. Their failure was reported before the first migration.
	requireStatus(t, request(a, "POST", "/api/push/subscription", admin, pushBody("https://fcm.googleapis.com/fcm/send/admin")), 204)
	for i := range 4 {
		issueFor(t, a, other, deviceFor(t, a, other, fmt.Sprintf("Pending %d", i)))
	}
	for _, id := range revoke {
		requireStatus(t, request(a, "POST", "/api/devices/"+id+"/revoke", other, ""), 202)
	}
	drainFailedServer(t, a, w, old, "SSH connection failed")
	replaceAWGServer(t, a, admin, w)
	expectedPushes := 1
	for i, reason := range reasons {
		p := issueFor(t, a, owner, devices[i])
		drainFailedServer(t, a, w, old, reason)
		requireStatus(t, request(a, "GET", "/api/profiles/"+p.ID+"/download", owner, ""), 200)
		migration := i < 4
		expected := "migration_cleanup"
		if !migration {
			expected = "sync"
			if reason == deployer.ErrHostKey.Error() {
				expected = "host_key_mismatch"
			}
			expectedPushes++
		}
		ns, err := a.db.Inbox(ctx, admin.user)
		if err != nil || len(ns) != i+2 || ns[0].Operation != expected || (ns[0].Severity == "info") != migration {
			t.Fatalf("%s: wrong alert %+v, %v", reason, ns, err)
		}
		servers, err := a.db.Servers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range servers {
			if s.MigrationCleanup != (s.ID == old && migration) {
				t.Fatal("server error incorrectly classified", reason, s.ID)
			}
		}
		if err := a.db.QueuePush(ctx); err != nil {
			t.Fatal(err)
		}
		var pushes int
		if err := a.db.Pool.QueryRow(ctx, "SELECT count(*) FROM push_outbox").Scan(&pushes); err != nil || pushes != expectedPushes {
			t.Fatal("push count", reason, pushes, expectedPushes, err)
		}
	}
	r := request(a, "GET", "/api/admin/jobs", admin, "")
	requireStatus(t, r, 200)
	var jobs []store.Job
	if err := json.Unmarshal(r.Body.Bytes(), &jobs); err != nil {
		t.Fatal(err)
	}
	var cleanups int
	for _, j := range jobs {
		if j.MigrationOnly {
			if j.ServerID != old || j.Kind != "sync" {
				t.Fatal("new installation marked as cleanup")
			}
			cleanups++
		}
	}
	if cleanups != len(reasons) {
		t.Fatal("missing job context", cleanups)
	}
}

func TestMigrationQueueMerges(t *testing.T) {
	for _, scenario := range []string{"queued", "queuedAfter", "running", "interrupted", "succeeded"} {
		t.Run(scenario, func(t *testing.T) {
			a, admin, old, w, _ := vpnSetup(t)
			ctx := context.Background()
			user := account(t, a, "user")
			phone := deviceFor(t, a, user, "Phone")
			laptop := deviceFor(t, a, user, "Laptop")
			issueFor(t, a, user, phone)
			issueFor(t, a, user, laptop)
			applyJob(t, a, w, "")
			replaceAWGServer(t, a, admin, w)
			if scenario == "queuedAfter" {
				issueFor(t, a, user, phone)
			}
			path := "/api/devices/" + laptop
			if scenario == "queued" || scenario == "running" {
				requireStatus(t, request(a, "DELETE", path+"?local=true", admin, ""), 202)
			} else {
				requireStatus(t, request(a, "POST", path+"/revoke", admin, ""), 202)
			}
			if scenario == "queued" {
				issueFor(t, a, user, phone)
			} else if scenario != "queuedAfter" {
				j, err := a.db.Claim(ctx)
				if err != nil || j.ServerID != old {
					t.Fatal(j, err)
				}
				target, err := a.db.Target(ctx, old)
				if err != nil {
					t.Fatal(err)
				}
				issueFor(t, a, user, phone)
				switch scenario {
				case "running":
					err = a.db.Finish(ctx, j, target, "SSH connection failed")
				case "interrupted":
					err = a.db.RecoverInterruptedJobs(ctx)
				case "succeeded":
					err = a.db.Finish(ctx, j, target, "")
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			drainFailedServer(t, a, w, old, "SSH connection failed")
			ns, err := a.db.Inbox(ctx, admin.user)
			if err != nil || len(ns) != 1 {
				t.Fatal(ns, err)
			}
			n := ns[0]
			if scenario == "succeeded" {
				if n.Operation != "migration_cleanup" || n.Severity != "info" || n.ActorNames != user.user.Username {
					t.Fatal("successful preceding operation carried into migration", n)
				}
			} else if n.Operation != "sync" || n.Severity != "warning" || !strings.Contains(n.ActorNames, admin.user.Username) || !strings.Contains(n.ActorNames, user.user.Username) {
				t.Fatal("explicit operation was silenced or lost an actor", n)
			}
		})
	}
}
