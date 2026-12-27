package deployer

import (
	_ "embed"
	"net/netip"
	"strings"

	"github.com/NetherQuartz/cu-chi/internal/egress"
)

type WarpCheck = egress.WarpCheck

// Request one extra byte over SSH to detect truncated reports.
const warpReportLimit = 128

//go:embed warp_check.sh
var warpChecks string

// Only these short records may cross the SSH boundary. Ignore the order of
// the four parallel requests, reject duplicate, missing or malformed records.
func warpEvidence(out string) WarpCheck {
	invalid := WarpCheck{Result: "management"}
	if len(out) > warpReportLimit {
		return invalid
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 4 {
		return invalid
	}
	fields := map[string]string{}
	for _, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok || v == "" || fields[k] != "" {
			return invalid
		}
		fields[k] = v
	}
	w := WarpCheck{Result: "data", Tested: 3, Controls: []string{}}
	for _, name := range []string{"google", "apple"} {
		switch fields[name] {
		case "1":
			w.Controls = append(w.Controls, name)
		case "0":
		default:
			return invalid
		}
	}
	if aws := fields["aws"]; aws != "-" {
		if !warpAddress(aws) {
			return invalid
		}
		w.ExternalIP = aws
		w.Controls = append(w.Controls, "aws")
	}
	w.Passed = len(w.Controls)
	switch trace := fields["trace"]; trace {
	case "off":
		w.Result = "off"
		w.ExternalIP = ""
	case "-":
	default:
		if !warpAddress(trace) {
			return invalid
		}
		w.TraceIP = trace
		w.Result = "partial"
		if w.Passed >= 2 {
			w.Result = "ok"
		}
	}
	return w
}

// These are observations only. They are never used as dial targets.
func warpAddress(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && ip.As4()[0] != 0 && ip.As4()[0] < 240
}
