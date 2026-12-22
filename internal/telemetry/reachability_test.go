package telemetry

import "testing"

func TestClassifyReachability(t *testing.T) {
	for _, tt := range []struct{ dns, site, control, ssh, issue, want string }{
		{"ok", "ok", "skipped", "", "", "ok"},
		{"ok", "content", "skipped", "", "", "ok"},
		{"ok", "tcp", "ok", "ssh_connect_failed", "ssh_connect_failed", "unreachable"},
		{"ok", "tcp", "tcp", "ssh_connect_failed", "ssh_connect_failed", "network"},
		{"ok", "tcp", "ok", "", "", "site"},
		{"ok", "tls", "ok", "", "", "site"},
		{"ok", "http", "ok", "", "", "site"},
		{"ok", "ok", "skipped", "ssh_handshake_failed", "ssh_handshake_failed", "ssh_only"},
		{"ok", "ok", "skipped", "host_key_mismatch", "host_key_mismatch", "unknown"},
		{"ok", "ok", "skipped", "", "xray_stopped", "server"},
		{"ok", "tcp", "ok", "", "site_stopped", "server"},
		{"ok", "tcp", "ok", "memory_pressure", "memory_pressure", "server"},
		{"mismatch", "ok", "ok", "", "", "dns"},
		{"error", "ok", "dns", "", "", "dns"},
		{"error", "invalid", "skipped", "", "", "unknown"},
	} {
		r := Reachability{DNS: tt.dns, Site: tt.site, Control: tt.control}
		got := r.Classify(tt.ssh, tt.issue)
		if got.Diagnosis != tt.want || got.SSH != tt.ssh {
			t.Errorf("classify %+v: got %+v", tt, got)
		}
	}
}
