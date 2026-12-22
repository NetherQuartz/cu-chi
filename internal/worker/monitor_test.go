package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
)

func TestMonitorFailure(t *testing.T) {
	for _, tt := range []struct {
		err, ctxErr error
		want        string
	}{
		{deployer.ErrHostKey, context.DeadlineExceeded, "host_key_mismatch"},
		{deployer.ErrSSHConnect, nil, "ssh_connect_failed"},
		{deployer.ErrSSHHandshake, nil, "ssh_handshake_failed"},
		{deployer.ErrDockerUnavailable, nil, "docker_unavailable"},
		{deployer.ErrMemoryPressure, nil, "memory_pressure"},
		{errors.New("stuck"), context.DeadlineExceeded, "monitor_timeout"},
		{errors.New("private details"), nil, "collection_failed"},
	} {
		if got := monitorFailure(tt.err, tt.ctxErr); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}
