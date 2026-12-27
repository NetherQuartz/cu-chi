package httpapp

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/jackc/pgx/v5"
)

// Reproduce a short, recovered AWG outage immediately followed by another
// in the same hour. The second incident used to need a manual reconnect.
func TestWarpAWGRecurringOutage(t *testing.T) {
	a, admin, id, _, _ := vpnSetup(t)
	ctx := t.Context()
	if _, err := a.db.Pool.Exec(ctx, "UPDATE servers SET applied_egress_mode='warp',egress_mode='warp' WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	target, err := a.db.Target(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	good := egress.WarpCheck{Result: "ok", Tested: 3, Passed: 3, Controls: []string{"google", "apple", "aws"}, TraceIP: "192.0.2.1", ExternalIP: "192.0.2.2"}
	bad := egress.WarpCheck{Result: "partial", Tested: 3, Passed: 1, Controls: []string{"aws"}, TraceIP: "192.0.2.1", ExternalIP: "192.0.2.2"}
	at := time.Now().UTC().Truncate(time.Microsecond)
	save := func(c egress.WarpCheck) *store.WarpHealth {
		t.Helper()
		at = at.Add(time.Millisecond)
		if err := a.db.SaveProbeDetails(ctx, id, target.Generation, at, c); err != nil {
			t.Fatal(err)
		}
		return watchHealth(t, a, admin)
	}
	attempt := func() {
		t.Helper()
		r, e := a.db.ClaimWarpReconnect(ctx)
		if e != nil || r.ID != id || r.Protocol != "awg" {
			t.Fatal("missing AWG retry", e, r)
		}
		if e = a.db.FinishWarpReconnect(ctx, r, "ok"); e != nil {
			t.Fatal(e)
		}
	}
	save(bad)
	save(bad)
	attempt()
	save(good)
	save(good)
	ageWarpStarts(t, a, 12*60)
	save(bad)
	save(bad)
	attempt()
	h := save(bad)
	if h.Incident == "" || h.State != "failed" || h.AutoAttempts != 1 || h.RetryAt == nil || h.RetryLimited || !slices.Equal(h.Controls, []string{"aws"}) {
		t.Fatal("no retry scheduled after failed verification", h)
	}
	if _, err := a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("restarted before a new observation")
	}
	ageWarpStarts(t, a, 61)
	if _, err := a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("a timer alone restarted traffic")
	}
	if h = save(bad); h.State != "queued" || h.RetryAt != nil {
		t.Fatal("second attempt missing", h)
	}
	attempt()
	h = save(good)
	if h.Incident == "" || h.AutoAttempts != 2 || !h.Automatic || h.LastFailure == nil || !slices.Equal(h.LastFailure.Controls, []string{"aws"}) || h.RetryAt != nil {
		t.Fatal("unexpected first success", h)
	}
	if h = save(good); h.Incident != "" || h.AutoAttempts != 0 || h.State != "recovered" || h.Attempts != 2 {
		t.Fatal("did not confirm recovery", h)
	}
	events, err := a.db.Inbox(ctx, admin.user)
	if err != nil || len(events) != 2 || events[0].Kind != "recovery" || events[1].Kind != "outage" {
		t.Fatal("want one alert and one recovery", err, len(events))
	}
}

func TestWarpRetryBackoff(t *testing.T) {
	a, admin, target := warpTestNode(t)
	ctx := t.Context()
	at := time.Now().UTC().Truncate(time.Microsecond)
	bad := egress.WarpCheck{Result: "data", Tested: 3, Passed: 0, Controls: []string{}}
	sample := func(c egress.WarpCheck) *store.WarpHealth {
		t.Helper()
		at = at.Add(time.Millisecond)
		if err := a.db.SaveXrayWarpDetails(ctx, target, at, c); err != nil {
			t.Fatal(err)
		}
		return watchHealth(t, a, admin)
	}
	empty := func() {
		t.Helper()
		if _, err := a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("unexpected start", err)
		}
	}
	sample(bad)
	sample(bad)
	for i, minutes := range []int{1, 3, 15, 60} {
		r, err := a.db.ClaimWarpReconnect(ctx)
		if err != nil {
			t.Fatal(i, err)
		}
		if err = a.db.FinishWarpReconnect(ctx, r, "ok"); err != nil {
			t.Fatal(err)
		}
		h := sample(bad)
		if h.RetryAt == nil || h.AutoAttempts != i+1 || h.State != "failed" || h.Controls == nil || h.RetryLimited {
			t.Fatal("incorrect retry", i, h)
		}
		var started time.Time
		if err = a.db.Pool.QueryRow(ctx, "SELECT started_at FROM warp_watch").Scan(&started); err != nil {
			t.Fatal(err)
		}
		if d := h.RetryAt.Sub(started); d != time.Duration(minutes)*time.Minute {
			t.Fatalf("attempt %d retry after %s", i+1, d)
		}
		sample(bad)
		empty()
		ageWarpStarts(t, a, minutes*60+2)
		empty()
		if minutes == 60 {
			break
		}
		if h = sample(bad); h.State != "queued" {
			t.Fatal("did not schedule retry", i, h)
		}
	}
	// A successful pre-retry probe, even with one slow site, cancels the retry.
	ok := egress.WarpCheck{Result: "ok", Tested: 3, Passed: 2, Controls: []string{"google", "apple"}}
	h := sample(ok)
	if h.RetryAt != nil || h.State == "queued" {
		t.Fatal("late recovery ignored", h)
	}
	empty()
	sample(ok)
	events, err := a.db.Inbox(ctx, admin.user)
	if err != nil || len(events) != 2 {
		t.Fatal("retries duplicated notices", err, len(events))
	}
}

func TestWarpRetryFences(t *testing.T) {
	for _, tc := range []string{"stale", "maintenance", "direct", "revision", "hourly", "technical", "transient", "healthy", "conflict", "manual"} {
		t.Run(tc, func(t *testing.T) {
			a, admin, target := warpTestNode(t)
			ctx := t.Context()
			at := time.Now().UTC().Truncate(time.Microsecond)
			save := func(c egress.WarpCheck) {
				t.Helper()
				at = at.Add(time.Millisecond)
				if err := a.db.SaveXrayWarpDetails(ctx, target, at, c); err != nil {
					t.Fatal(err)
				}
			}
			exec := func(sql string) {
				t.Helper()
				if _, err := a.db.Pool.Exec(ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			bad := egress.WarpCheck{Result: "partial", Tested: 3, Passed: 1, Controls: []string{"apple"}}
			save(bad)
			save(bad)
			r, err := a.db.ClaimWarpReconnect(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err = a.db.FinishWarpReconnect(ctx, r, "ok"); err != nil {
				t.Fatal(err)
			}
			if tc == "transient" {
				save(egress.WarpCheck{Result: "management"})
				ageWarpStarts(t, a, 61)
				save(bad)
				if _, err = a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("management fault counted as a failed exit", err)
				}
				save(bad)
				if r, err = a.db.ClaimWarpReconnect(ctx); err != nil || r.ID != target.ID {
					t.Fatal("temporary SSH failure permanently blocked recovery", err)
				}
				return
			}
			save(bad)
			ageWarpStarts(t, a, 61)
			if tc == "manual" {
				if err = a.db.RequestWarpReconnect(ctx, admin.user, target.ID, "xhttp"); err != nil {
					t.Fatal(err)
				}
				if h := watchHealth(t, a, admin); h.Automatic || h.RetryAt != nil {
					t.Fatal("manual request did not supersede pending retry", h)
				}
				return
			}
			save(bad)
			if h := watchHealth(t, a, admin); h.State != "queued" {
				t.Fatal("expected queued retry", h)
			}
			switch tc {
			case "stale":
				exec("UPDATE warp_watch SET checked_at=now()-interval '2 minutes'")
			case "maintenance":
				if err = a.db.Maintenance(ctx, admin.user, target.ID, 30); err != nil {
					t.Fatal(err)
				}
			case "direct":
				exec("UPDATE xray_nodes SET egress_mode='direct'")
			case "revision":
				exec("UPDATE xray_nodes SET revision=revision+1")
			case "hourly":
				exec("UPDATE warp_watch SET auto_starts=array_fill(now()-interval '2 minutes',ARRAY[6])")
			case "technical":
				save(egress.WarpCheck{Result: "management"})
			case "healthy":
				save(egress.WarpCheck{Result: "ok", Passed: 3, Tested: 3, Controls: []string{"google", "apple", "aws"}})
			case "conflict":
				exec("UPDATE warp_watch SET started_at=now()")
			default:
				t.Fatalf("unknown case %q", tc)
			}
			if _, err = a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("invalid automatic retry", err)
			}
		})
	}
}

func TestWarpProbeAfterPanelRollback(t *testing.T) {
	a, admin, target := warpTestNode(t)
	ctx := t.Context()
	at := time.Now().UTC().Truncate(time.Microsecond)
	good := egress.WarpCheck{Result: "ok", Tested: 3, Passed: 3, Controls: []string{"google", "apple", "aws"}}
	if err := a.db.SaveXrayWarpDetails(ctx, target, at, good); err != nil {
		t.Fatal(err)
	}
	// The 028 worker knows the counts but does not write controls. Exercise
	// both a changed count and a later sample with the same count.
	for _, passed := range []int{1, 3} {
		_, err := a.db.Pool.Exec(ctx, `UPDATE warp_watch SET checked_at=checked_at+interval '1 minute',
 result=CASE WHEN $1::smallint=3 THEN 'ok' ELSE 'partial' END,passed=$1,tested=3`, passed)
		if err != nil {
			t.Fatal("older worker could not save a probe", err)
		}
		if h := watchHealth(t, a, admin); h.Passed != passed || h.Controls != nil {
			t.Fatal("reported stale per-site details", h)
		}
	}
	if err := a.db.SaveXrayWarpDetails(ctx, target, at.Add(3*time.Minute), good); err != nil {
		t.Fatal(err)
	}
	if h := watchHealth(t, a, admin); !slices.Equal(h.Controls, good.Controls) {
		t.Fatal("new worker lost controls", h)
	}
}
