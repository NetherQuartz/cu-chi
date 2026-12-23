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

//go:embed xhttp_health.sh
var xhttpHealth string

// ProbeXHTTPWarp sends a blank probe template. Only the VPS can fill in the
// synthetic client ID and XHTTP path from the currently committed release.
func (SSH) ProbeXHTTPWarp(ctx context.Context, c Credentials, id string, revision int64, domain string) string {
	if !idRE.MatchString(id) || revision < 1 || !xray.ValidDomain(domain) {
		return "configuration"
	}
	_, template, err := xray.XHTTPConfigs(domain, "0000000000000000", "", nil)
	if err != nil {
		return "configuration"
	}
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	client, err := dial(ctx, c)
	if err != nil {
		if errors.Is(err, ErrHostKey) {
			return "host_key_mismatch"
		}
		return "management"
	}
	defer client.Close()
	args := []string{id, strconv.FormatInt(revision, 10), xray.Image, siteImage, domain, string(template)}
	out, err := runWithOutputLimit(ctx, client, c.User, xhttpHealth, args, nil, 64)
	if err != nil {
		return "management"
	}
	return xhttpProbeResult(out)
}

func xhttpProbeResult(out string) string {
	switch strings.TrimSpace(out) {
	case "XHTTP_HEALTH_ok":
		return "ok"
	case "XHTTP_HEALTH_data":
		return "data"
	case "XHTTP_HEALTH_off":
		return "off"
	case "XHTTP_HEALTH_configuration":
		return "configuration"
	case "XHTTP_HEALTH_skipped":
		return "skipped"
	default:
		return "management"
	}
}
