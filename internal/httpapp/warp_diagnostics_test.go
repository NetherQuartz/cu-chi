package httpapp

import (
	"errors"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/jackc/pgx/v5"
)

func transportFailure() egress.WarpCheck {
	return egress.WarpCheck{Result: "data", Tested: 3, Controls: []string{}, Diagnostics: &egress.WarpDiagnostics{
		DNS:     map[string]string{"1.1.1.1": "timeout", "1.0.0.1": "timeout", "8.8.8.8": "timeout"},
		HTTPS:   map[string]string{"trace": "timeout", "trace_alt": "timeout", "numeric": "timeout", "apple": "dns", "google": "dns", "aws": "dns"},
		Metrics: map[string]uint64{"udp_in_errors": 2, "rx_bytes": 123},
	}}
}

func TestWarpDiagnosisAndRestart(t *testing.T) {
	for _, protocol := range []string{"awg", "xhttp"} {
		t.Run(protocol, func(t *testing.T) {
			var a *App
			var admin identity
			var save func(time.Time, egress.WarpCheck) error
			ctx := t.Context()
			if protocol == "awg" {
				var id string
				a, admin, id, _, _ = vpnSetup(t)
				if _, err := a.db.Pool.Exec(ctx, "UPDATE servers SET applied_egress_mode='warp',egress_mode='warp' WHERE id=$1", id); err != nil {
					t.Fatal(err)
				}
				target, err := a.db.Target(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				save = func(at time.Time, c egress.WarpCheck) error {
					return a.db.SaveProbeDetails(ctx, id, target.Generation, at, c)
				}
			} else {
				var target store.XrayWarpTarget
				a, admin, target = warpTestNode(t)
				save = func(at time.Time, c egress.WarpCheck) error { return a.db.SaveXrayWarpDetails(ctx, target, at, c) }
			}
			viewer := account(t, a, "user")
			at := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
			sample := func(c egress.WarpCheck) *store.WarpHealth {
				t.Helper()
				at = at.Add(time.Millisecond)
				if err := save(at, c); err != nil {
					t.Fatal(err)
				}
				return watchHealth(t, a, admin)
			}
			noRestart := func() {
				t.Helper()
				if _, err := a.db.ClaimWarpReconnect(ctx); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("unexpected restart", err)
				}
			}
			dns := transportFailure()
			dns.Diagnostics.Cause = "transport" // never trust a supplied label
			dns.Diagnostics.HTTPS["numeric"] = "ok"
			for range 3 {
				h := sample(dns)
				if h.Diagnostics == nil || h.Diagnostics.Cause != "dns" || h.State == "queued" {
					t.Fatal(h)
				}
				noRestart()
			}
			if h := watchHealth(t, a, admin); h.Incident == "" {
				t.Fatal("missed DNS alert")
			}
			services := transportFailure()
			services.Result = "partial"
			services.TraceIP = "192.0.2.11"
			services.Diagnostics.HTTPS["trace"] = "ok"
			services.Diagnostics.DNS["8.8.8.8"] = "ok"
			for _, k := range []string{"apple", "google", "aws"} {
				services.Diagnostics.HTTPS[k] = "http_429"
			}
			for range 3 {
				h := sample(services)
				if h.Diagnostics.Cause != "services" {
					t.Fatal(h.Diagnostics)
				}
				noRestart()
			}
			for range 2 {
				sample(egress.WarpCheck{Result: "data", Tested: 3, Controls: []string{}})
				noRestart()
			}
			sample(transportFailure())
			noRestart()
			sample(dns)
			sample(transportFailure())
			noRestart()
			h := sample(transportFailure())
			if h.State != "queued" || len(h.RecentFailures) != 10 || !h.RecentFailures[0].At.Equal(at) || h.RecentFailures[0].Diagnostics.Metrics["udp_in_errors"] != 2 || h.RecentFailures[1].Diagnostics.Cause != "transport" {
				t.Fatal("missing pre-restart evidence", h)
			}
			rows, err := a.db.Health(ctx, viewer.user)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if row.Warp != nil {
					t.Fatal("diagnostics exposed to ordinary user")
				}
			}
			// A good numeric sample after queueing must cancel the pending restart.
			sample(dns)
			noRestart()
			off := transportFailure()
			off.Result = "off"
			off.Diagnostics.HTTPS["trace"] = "off"
			off.Diagnostics.HTTPS["numeric"] = "ok"
			sample(off)
			sample(off)
			r, err := a.db.ClaimWarpReconnect(ctx)
			if err != nil || r.Protocol != protocol {
				t.Fatal("explicit direct exit ignored", err)
			}
			if err = a.db.FinishWarpReconnect(ctx, r, "ok"); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				h = sample(egress.WarpCheck{Result: "ok", Tested: 3, Passed: 3, Controls: []string{"apple", "google", "aws"}})
			}
			if h.Incident != "" || h.Diagnostics != nil || len(h.RecentFailures) != 10 || h.LastFailure.Diagnostics.Cause != "off" || h.RecentFailures[3].Diagnostics.Cause != "transport" {
				t.Fatal("evidence lost after recovery", h)
			}
		})
	}
}
