package egress

// WarpCheck contains only normalized probe results. No response bodies or peer credentials.
type WarpCheck struct {
	Result     string
	TraceIP    string
	ExternalIP string
	Passed     int
	Tested     int
	// Controls lists successful checks in stable order (google, apple, aws).
	// WARP itself is confirmed only by the trace, even if all controls pass.
	Controls    []string
	Diagnostics *WarpDiagnostics
}

// Only fixed control names, outcome codes and optional monotonic counters
// (plus handshake age) are accepted at the SSH boundary.
type WarpDiagnostics struct {
	Cause   string            `json:"cause"`
	DNS     map[string]string `json:"dns"`
	HTTPS   map[string]string `json:"https"`
	Metrics map[string]uint64 `json:"metrics,omitempty"`
}

// Cause classifies the observed symptom. A failed hostname request can be
// DNS, HTTP or a proxy error. Never use that alone to restart a tunnel.
func (w WarpCheck) Cause() string {
	d := w.Diagnostics
	if d == nil || w.Tested != 3 {
		return "uncertain"
	}
	if w.Result == "off" && (d.HTTPS["trace"] == "off" || d.HTTPS["trace_alt"] == "off") {
		return "off"
	}
	if w.Result == "ok" {
		return "healthy"
	}
	unreachable := func(status string) bool {
		return status == "timeout" || status == "connect"
	}
	dnsOK, dnsUnreachable := false, true
	for _, ip := range []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"} {
		dnsOK = dnsOK || d.DNS[ip] == "ok"
		dnsUnreachable = dnsUnreachable && unreachable(d.DNS[ip])
	}
	// A TLS error, HTTP rejection or a positive DNS answer means some
	// traffic is still getting through. Missing evidence is inconclusive.
	transport := w.Result == "data" && w.Passed == 0 && w.TraceIP == "" && dnsUnreachable
	for _, key := range []string{"trace", "trace_alt", "numeric"} {
		transport = transport && unreachable(d.HTTPS[key])
	}
	dnsFailures := 0
	for _, key := range []string{"google", "apple", "aws"} {
		code := d.HTTPS[key]
		if code == "dns" {
			dnsFailures++
		}
		transport = transport && (unreachable(code) || code == "dns" || code == "proxy")
	}
	switch {
	case transport:
		return "transport"
	case w.TraceIP == "" && w.Passed >= 2:
		return "trace"
	case w.TraceIP != "" || d.HTTPS["numeric"] == "ok":
		if w.Passed < 2 && (!dnsOK || dnsFailures >= 2) {
			return "dns"
		}
		if w.Passed < 2 {
			return "services"
		}
	}
	return "uncertain"
}
