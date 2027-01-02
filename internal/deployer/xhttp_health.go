package deployer

import (
	"context"
	_ "embed"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

//go:embed xhttp_health.sh
var xhttpHealthScript string

//go:embed warp_dns.py
var warpDNS string

var xhttpHealth = strings.NewReplacer("# WARP_CONTROLS", warpChecks, "# WARP_DNS", warpDNS, "# WARP_METRICS", warpMetrics, "# XRAY_EGRESS", xrayEgress).Replace(xhttpHealthScript)

// ProbeXHTTPWarp sends a blank probe template. Only the VPS can fill in the
// synthetic client ID and XHTTP path from the currently committed release.
func (ssh SSH) ProbeXHTTPWarp(ctx context.Context, c Credentials, id string, revision int64, domain string) string {
	return ssh.ProbeXHTTPWarpDetails(ctx, c, id, revision, domain).Result
}

func (SSH) ProbeXHTTPWarpDetails(ctx context.Context, c Credentials, id string, revision int64, domain string) WarpCheck {
	return probeXrayExit(ctx, c, id, revision, domain, "")
}

// ProbeXrayOutboundDetails checks a managed exit on either transport. An
// empty domain selects the REALITY listener rather than the HTTPS site.
func (SSH) ProbeXrayOutboundDetails(ctx context.Context, c Credentials, id string, revision int64, domain, expectedIP string) WarpCheck {
	if !egress.ValidOutboundIP(expectedIP) || c.Host == expectedIP {
		return WarpCheck{Result: "configuration"}
	}
	return probeXrayExit(ctx, c, id, revision, domain, expectedIP)
}

func probeXrayExit(ctx context.Context, c Credentials, id string, revision int64, domain, expectedIP string) WarpCheck {
	if !idRE.MatchString(id) || revision < 1 {
		return WarpCheck{Result: "configuration"}
	}
	var template []byte
	var err error
	if expectedIP != "" && domain == "" {
		_, template, err = xray.Configs(xray.Identity{}, "", "", nil)
	} else {
		_, template, err = xray.XHTTPConfigs(domain, "0000000000000000", "", nil)
	}
	if err != nil {
		return WarpCheck{Result: "configuration"}
	}
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	client, err := dial(ctx, c)
	if err != nil {
		if errors.Is(err, ErrHostKey) {
			return WarpCheck{Result: "host_key_mismatch"}
		}
		return WarpCheck{Result: "management"}
	}
	defer client.Close()
	args := []string{id, strconv.FormatInt(revision, 10), xray.Image, siteImage, domain, string(template)}
	if expectedIP != "" {
		args = append(args, "outbound:"+expectedIP)
	}
	out, err := runWithOutputLimit(ctx, client, c.User, xhttpHealth, args, nil, warpReportLimit+1)
	if err != nil {
		return WarpCheck{Result: "management"}
	}
	if expectedIP != "" {
		switch strings.TrimSpace(out) {
		case "XHTTP_HEALTH_outbound_ok":
			return WarpCheck{Result: "ok"}
		case "XHTTP_HEALTH_outbound_data":
			return WarpCheck{Result: "data"}
		case "XHTTP_HEALTH_configuration", "XHTTP_HEALTH_skipped":
			return xhttpEvidence(out)
		default:
			return WarpCheck{Result: "management"}
		}
	}
	return xhttpEvidence(out)
}

func xhttpEvidence(out string) WarpCheck {
	switch strings.TrimSpace(out) {
	case "XHTTP_HEALTH_configuration":
		return WarpCheck{Result: "configuration"}
	case "XHTTP_HEALTH_skipped":
		return WarpCheck{Result: "skipped"}
	default:
		return warpEvidence(out)
	}
}
