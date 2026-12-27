package deployer

import (
	"context"
	_ "embed"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/xray"
)

//go:embed warp_reconnect.sh
var warpReconnect string

// ReconnectWarp refreshes only the installed WARP transport. A successful
// command still needs an independent probe before reporting recovery.
func (SSH) ReconnectWarp(ctx context.Context, c Credentials, id, protocol string, revision int64) string {
	if !idRE.MatchString(id) || revision < 1 || (protocol != "awg" && protocol != "xhttp") {
		return "configuration"
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	client, err := dial(ctx, c)
	if errors.Is(err, ErrHostKey) {
		return "host_key_mismatch"
	}
	if err != nil {
		return "management"
	}
	defer client.Close()
	args := []string{id, protocol, strconv.FormatInt(revision, 10), xray.Image, siteImage}
	out, err := runWithOutputLimit(ctx, client, c.User, warpReconnect, args, nil, 64)
	if err != nil {
		return "management"
	}
	switch strings.TrimSpace(out) {
	case "WARP_RECONNECT_OK":
		return "ok"
	case "WARP_RECONNECT_BUSY":
		return "skipped"
	case "WARP_RECONNECT_INVALID":
		return "configuration"
	default:
		return "management"
	}
}
