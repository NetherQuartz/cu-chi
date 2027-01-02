package worker

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/jackc/pgx/v5"
)

type outboundRemote interface {
	ApplyOutbound(context.Context, deployer.Credentials, deployer.OutboundPayload) error
}

// An entry only receives its configuration once the exit has confirmed the
// peer. Never interpret a missing dependency as permission to use direct.
func (w *Worker) outboundProfile(ctx context.Context, id, protocol, exit string) (*egress.Config, error) {
	p, err := w.DB.OutboundProfile(ctx, id, protocol, exit)
	if err != nil {
		return nil, errors.New("outbound_unavailable")
	}
	key, err := w.Box.Open(p.Encrypted, store.PeerNamespace(exit, id, protocol))
	if err != nil {
		return nil, errors.New("outbound_configuration_invalid")
	}
	defer clear(key)
	cfg, err := egress.NewOutbound(string(key), p.PublicKey, p.IP, p.Address)
	if err != nil {
		return nil, errors.New("outbound_configuration_invalid")
	}
	return &cfg, nil
}

func (w *Worker) outboundNext(ctx context.Context) bool {
	remote, ok := w.Remote.(outboundRemote)
	if !ok {
		return false
	}
	job, err := w.DB.NextOutbound(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	if err != nil {
		slog.Warn("outbound queue unavailable")
		return false
	}
	op, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	guard, err := w.DB.BeginServerUse(op, job.ID)
	if err != nil {
		return false
	}
	defer guard.Rollback(context.Background())
	failure := ""
	if err = w.applyOutbound(op, remote, job); err != nil {
		failure = err.Error()
		slog.Warn("outbound deployment failed", "server", job.ID, "reason", failure)
	}
	done, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if err = w.DB.FinishOutbound(done, job, failure); err != nil {
		slog.Warn("outbound deployment result could not be saved")
		return false
	}
	return true
}

func (w *Worker) applyOutbound(ctx context.Context, remote outboundRemote, job store.OutboundWork) error {
	t, err := w.DB.Target(ctx, job.ID)
	if err != nil {
		return errors.New("outbound_unavailable")
	}
	c, secret, err := w.credentials(t)
	if err != nil {
		return err
	}
	defer clear(secret)
	key, err := w.Box.Open(job.Encrypted, "outbound:"+job.ID)
	if err != nil {
		return errors.New("outbound_configuration_invalid")
	}
	defer clear(key)
	p := deployer.OutboundPayload{ServerID: job.ID, Image: w.Image, Generation: job.Generation, PrivateKey: string(key), PublicIP: t.Hostname}
	for _, peer := range job.Peers {
		p.Peers = append(p.Peers, deployer.OutboundPeer(peer))
	}
	return remote.ApplyOutbound(ctx, c, p)
}
