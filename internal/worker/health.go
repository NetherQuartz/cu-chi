package worker

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/jackc/pgx/v5"
)

func (w *Worker) probeNext(ctx context.Context) {
	remote, ok := w.Remote.(interface {
		ProbeAWGDetails(context.Context, deployer.Credentials, string, int64, awg.Settings, string) deployer.WarpCheck
	})
	if !ok {
		return
	}
	id, err := w.DB.NextProbe(ctx)
	if err != nil {
		return
	}
	guard, lockErr := w.DB.BeginServerUse(ctx, id)
	if lockErr != nil {
		return
	}
	defer guard.Rollback(context.Background())
	t, err := w.DB.Target(ctx, id)
	if err != nil {
		return
	}
	op, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	result := deployer.WarpCheck{Result: "configuration"}
	c, key, err := w.credentials(t)
	if err == nil {
		defer clear(key)
		raw, e := w.Box.Open(t.EncryptedSettings, "vpn:"+t.ID)
		if e == nil {
			defer clear(raw)
			var settings awg.Settings
			if json.Unmarshal(raw, &settings) == nil {
				expected := t.AppliedEgressMode
				if expected == "outbound" {
					expected += ":" + t.AppliedOutboundIP
				}
				result = remote.ProbeAWGDetails(op, c, id, t.Generation, settings, expected)
			}
		}
	}
	save, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if w.DB.SaveProbeDetails(save, id, t.Generation, time.Now(), result) != nil {
		slog.Warn("VPN probe result could not be saved")
	}
}

func (w *Worker) probeXHTTPWarpNext(ctx context.Context) {
	remote, ok := w.Remote.(interface {
		ProbeXHTTPWarpDetails(context.Context, deployer.Credentials, string, int64, string) deployer.WarpCheck
	})
	if !ok {
		return
	}
	target, err := w.DB.NextXrayWarpProbe(ctx)
	if err != nil {
		return
	}
	guard, err := w.DB.BeginServerUse(ctx, target.ID)
	if err != nil {
		return
	}
	defer guard.Rollback(context.Background())
	t, err := w.DB.Target(ctx, target.ID)
	if err != nil || t.XHTTPDomain != target.Domain {
		return
	}
	result := deployer.WarpCheck{Result: "configuration"}
	if c, key, err := w.credentials(t); err == nil {
		defer clear(key)
		op, cancel := context.WithTimeout(ctx, 55*time.Second)
		if target.OutboundID != "" {
			if r, ok := w.Remote.(interface {
				ProbeXrayOutboundDetails(context.Context, deployer.Credentials, string, int64, string, string) deployer.WarpCheck
			}); ok {
				result = r.ProbeXrayOutboundDetails(op, c, target.ID, target.Revision, target.Domain, target.IP)
			}
		} else {
			result = remote.ProbeXHTTPWarpDetails(op, c, target.ID, target.Revision, target.Domain)
		}
		cancel()
	}
	save, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if w.DB.SaveXrayWarpDetails(save, target, time.Now(), result) != nil {
		slog.Warn("XHTTP WARP probe result could not be saved")
	}
}

// Reconnect in the same leader loop as deployments. The transport takes its
// own remote lock and verifies the installed release before mutating anything.
func (w *Worker) reconnectNext(ctx context.Context) bool {
	remote, ok := w.Remote.(interface {
		ReconnectWarp(context.Context, deployer.Credentials, string, string, int64) string
	})
	if !ok {
		return false
	}
	req, err := w.DB.ClaimWarpReconnect(ctx)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("WARP recovery queue unavailable")
		}
		return false
	}
	result := "management"
	guard, err := w.DB.BeginServerUse(ctx, req.ID)
	if err == nil {
		defer guard.Rollback(context.Background())
		t, e := w.DB.Target(ctx, req.ID)
		if e == nil {
			if (req.Protocol == "xhttp" && t.XHTTPDomain == "") || (req.Protocol == "awg" && (t.Generation != req.Revision || t.EgressMode != "warp" || t.AppliedEgressMode != "warp")) {
				result = "skipped"
			} else if c, key, e := w.credentials(t); e == nil {
				defer clear(key)
				op, cancel := context.WithTimeout(ctx, 50*time.Second)
				result = remote.ReconnectWarp(op, c, req.ID, req.Protocol, req.Revision)
				cancel()
			}
		}
	}
	save, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = w.DB.FinishWarpReconnect(save, req, result); err != nil {
		slog.Warn("WARP recovery outcome unknown, verification pending")
	}
	return true
}
