package telemetry

// Reachability describes one observation from the portal. Record only stage
// codes, never URLs, DNS answers, raw errors or response data.
type Reachability struct {
	DNS       string `json:"dns"`
	Site      string `json:"site"`
	Control   string `json:"control"`
	SSH       string `json:"ssh"`
	Diagnosis string `json:"diagnosis"`
}

// Classify keeps direct host evidence (including a changed host key) ahead
// of inferences from the network. A timeout alone cannot identify a block.
func (r Reachability) Classify(ssh, issue string) Reachability {
	r.SSH = ssh
	switch {
	case issue == "memory_pressure" || issue == "docker_unavailable" || issue == "xray_stopped" || issue == "site_stopped":
		r.Diagnosis = "server"
	case ssh == "host_key_mismatch" || ssh == "credentials_unavailable" || r.Site == "invalid":
		r.Diagnosis = "unknown"
	case r.Site != "ok" && r.Site != "content" && r.Control != "ok" && r.Control != "skipped":
		r.Diagnosis = "network"
	case r.DNS != "ok":
		r.Diagnosis = "dns"
	case r.Site == "tcp" && (ssh == "ssh_connect_failed" || ssh == "monitor_timeout") && r.Control == "ok":
		r.Diagnosis = "unreachable"
	// A site deployed by an older portal can legitimately have different
	// HTML. Keep the discrepancy visible without reporting an outage.
	case r.Site != "ok" && r.Site != "content":
		r.Diagnosis = "site"
	case ssh != "":
		r.Diagnosis = "ssh_only"
	default:
		r.Diagnosis = "ok"
	}
	return r
}
