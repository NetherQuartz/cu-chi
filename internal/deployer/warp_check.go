package deployer

import (
	_ "embed"
	"net/netip"
	"strconv"
	"strings"

	"github.com/NetherQuartz/cu-chi/internal/egress"
)

type WarpCheck = egress.WarpCheck

// Request one extra byte over SSH to detect truncated reports.
const warpReportLimit = 640

//go:embed warp_check.sh
var warpChecks string

//go:embed warp_metrics.sh
var warpMetrics string

func validHTTPOutcome(s string) bool {
	switch s {
	case "timeout", "dns", "connect", "tls", "invalid", "proxy":
		return true
	}
	code, ok := strings.CutPrefix(s, "http_")
	if !ok || len(code) != 3 || code[0] < '1' || code[0] > '5' {
		return false
	}
	_, err := strconv.ParseUint(code, 10, 16)
	return err == nil
}

// Order is immaterial. A missing, duplicated or unknown field invalidates
// the entire sample rather than providing evidence for a restart.
func warpEvidence(out string) WarpCheck {
	invalid := WarpCheck{Result: "management"}
	if len(out) > warpReportLimit {
		return invalid
	}
	d := &egress.WarpDiagnostics{DNS: map[string]string{}, HTTPS: map[string]string{}, Metrics: map[string]uint64{}}
	w := WarpCheck{Result: "data", Tested: 3, Controls: []string{}, Diagnostics: d}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || v == "" {
			return invalid
		}
		switch k {
		case "1.1.1.1", "1.0.0.1", "8.8.8.8":
			if d.DNS[k] != "" {
				return invalid
			}
			switch v {
			case "ok", "timeout", "dns", "connect", "invalid", "proxy":
				d.DNS[k] = v
			default:
				return invalid
			}
		case "trace", "trace_alt", "google", "apple", "aws", "numeric":
			if d.HTTPS[k] != "" {
				return invalid
			}
			switch {
			case validHTTPOutcome(v):
				d.HTTPS[k] = v
			case k == "trace" || k == "trace_alt":
				if v == "off" {
					w.Result = "off"
					d.HTTPS[k] = "off"
				} else if warpAddress(v) {
					if k == "trace" || w.TraceIP == "" {
						w.TraceIP = v
					}
					d.HTTPS[k] = "ok"
				} else {
					return invalid
				}
			case k == "aws" && warpAddress(v):
				w.ExternalIP = v
				d.HTTPS[k] = "ok"
			case k != "aws" && v == "ok":
				d.HTTPS[k] = v
			default:
				return invalid
			}
		case "handshake_age_seconds", "rx_bytes", "tx_bytes", "udp_in_errors", "udp_buffer_errors", "rx_dropped", "tx_dropped":
			val, err := strconv.ParseUint(v, 10, 64)
			if _, dup := d.Metrics[k]; dup || err != nil {
				return invalid
			}
			d.Metrics[k] = val
		default:
			return invalid
		}
	}
	if len(d.DNS) != 3 || len(d.HTTPS) != 6 {
		return invalid
	}
	for _, k := range []string{"google", "apple", "aws"} {
		if d.HTTPS[k] == "ok" {
			w.Controls = append(w.Controls, k)
		}
	}
	w.Passed = len(w.Controls)
	if w.Result == "off" {
		w.TraceIP, w.ExternalIP = "", ""
	} else if w.TraceIP != "" {
		w.Result = "partial"
		if w.Passed >= 2 {
			w.Result = "ok"
		}
	}
	d.Cause = w.Cause()
	return w
}

// These are observations only. They are never used as dial targets.
func warpAddress(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && ip.As4()[0] != 0 && ip.As4()[0] < 240
}
