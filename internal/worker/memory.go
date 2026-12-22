package worker

import (
	"context"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/store"
)

type MemoryProbe func(context.Context, deployer.Credentials, string) (deployer.MemoryReport, error)

// MemoryCheck runs outside the deployment queue. Use the same host lock,
// credential binding and host key pin as the regular monitor.
func (w *Worker) MemoryCheck(ctx context.Context, u store.User, id string, probe MemoryProbe) (deployer.MemoryReport, error) {
	guard, err := w.DB.BeginServerUse(ctx, id)
	if err != nil {
		return deployer.MemoryReport{}, err
	}
	defer guard.Rollback(context.Background())
	t, err := w.DB.MemoryTarget(ctx, u.ID, id)
	if err != nil {
		return deployer.MemoryReport{}, err
	}
	c, key, err := w.credentials(t)
	if err != nil {
		return deployer.MemoryReport{}, err
	}
	defer clear(key)
	return probe(ctx, c, t.ID)
}
