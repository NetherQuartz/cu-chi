package worker

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/deployer"
)

func (w *Worker) probeNext(ctx context.Context) {
	remote, ok := w.Remote.(interface {
		Probe(context.Context, deployer.Credentials, string, int64, awg.Settings, string) string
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
	result := "configuration"
	c, key, err := w.credentials(t)
	if err == nil {
		defer clear(key)
		raw, e := w.Box.Open(t.EncryptedSettings, "vpn:"+t.ID)
		if e == nil {
			defer clear(raw)
			var settings awg.Settings
			if json.Unmarshal(raw, &settings) == nil {
				result = remote.Probe(op, c, id, t.Generation, settings, t.AppliedEgressMode)
			}
		}
	}
	save, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if w.DB.SaveProbe(save, id, t.Generation, time.Now(), result) != nil {
		slog.Warn("VPN probe result could not be saved")
	}
}

func (w *Worker) probeXHTTPWarpNext(ctx context.Context) {
	remote, ok := w.Remote.(interface {
		ProbeXHTTPWarp(context.Context, deployer.Credentials, string, int64, string) string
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
	result := "configuration"
	if c, key, err := w.credentials(t); err == nil {
		defer clear(key)
		op, cancel := context.WithTimeout(ctx, 55*time.Second)
		result = remote.ProbeXHTTPWarp(op, c, target.ID, target.Revision, target.Domain)
		cancel()
	}
	save, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	if w.DB.SaveXrayWarpProbe(save, target, time.Now(), result) != nil {
		slog.Warn("XHTTP WARP probe result could not be saved")
	}
}
