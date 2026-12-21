package deployer

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestGuardSSHNamespace runs only in the two disposable network namespaces
// created by tests/guard/run.sh. The fixture has no external interfaces.
func TestGuardSSHNamespace(t *testing.T) {
	if os.Getenv("CUCHI_TEST_GUARD_FIXTURE") != "1" {
		t.Skip("requires tests/guard/run.sh")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("requires the disposable Docker fixture")
	}
	clientNS, clientErr := os.Readlink("/proc/self/ns/net")
	serverNS, serverErr := os.Readlink("/proc/1/ns/net")
	if clientErr != nil || serverErr != nil || clientNS == serverNS {
		t.Fatal("requires isolated VPS and client network namespaces")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(read("/run/guard-test/host.pub"))
	if err != nil {
		t.Fatal(err)
	}
	const nas = "192.0.2.2"
	const other = "192.0.2.3"
	c := Credentials{User: "portal", Host: "192.0.2.1", Port: 22,
		Key: read("/run/guard-test/client"), Fingerprint: ssh.FingerprintSHA256(pub)}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	check := func(addr string, port int, want bool) {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(addr)}, Timeout: 400 * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(port)))
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != want {
			t.Fatalf("connect from %s to %d, want %v, got %v", addr, port, want, err)
		}
	}
	apply := func(p GuardPolicy, want string) {
		t.Helper()
		source, err := (SSH{}).Harden(ctx, c, p)
		if err != nil || source != want {
			t.Fatalf("port %d → %d, got source %q error %v, want %q", c.Port, p.Port, source, err, want)
		}
	}
	p := GuardPolicy{ServerID: "00000000-0000-4000-8000-000000000001", Operation: "00000000-0000-4000-8000-000000000002",
		Enabled: true, RestrictSSH: true, Xray: true, OriginalPort: 22, Port: 30222}
	check(nas, 22, true)
	check(other, 22, true)
	apply(p, nas)
	check(nas, 22, false)
	check(nas, p.Port, true)
	check(other, p.Port, false)

	// Simulate a worker restart after the remote commit but before the
	// inventory update. The original port is now blocked.
	apply(p, nas)
	c.Port = p.Port
	p.PreviousSource, p.WasEnabled = nas, true

	// A provider firewall refuses the trial port. The old connection must
	// restore both the active rules and the previous access restriction.
	p.Operation = "00000000-0000-4000-8000-000000000003"
	p.Port = 30223
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(`table inet provider {
	chain out {
		type filter hook output priority 0
		tcp dport 30223 reject with tcp reset
	}
}
`)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("provider firewall: %v: %s", e, out)
	}
	if _, e := (SSH{}).Harden(ctx, c, p); !errors.Is(e, ErrGuardProbe) {
		t.Fatalf("blocked trial port: %v", e)
	}
	if out, e := exec.CommandContext(ctx, "nft", "delete", "table", "inet", "provider").CombinedOutput(); e != nil {
		t.Fatalf("remove provider firewall: %v: %s", e, out)
	}
	check(nas, p.Port, false)
	check(nas, c.Port, true)
	check(other, c.Port, false)
	check(nas, 22, false)

	// Simulate loss of the control plane after finalization. Run the exact
	// rollback command recorded by the timer double in the VPS namespace.
	p.Operation = "00000000-0000-4000-8000-000000000004"
	client, e := dial(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	out, e := p.call(ctx, client, c.User, "stage", "on", "30223", nas, "443", "0", "22", "30222", nas, "on")
	if e != nil || !strings.Contains(out, "CUCHI_STAGED") {
		t.Fatalf("stage %q %v", out, e)
	}
	out, e = p.call(ctx, client, c.User, "finalize")
	client.Close()
	if e != nil || !strings.Contains(out, "CUCHI_FINAL") {
		t.Fatalf("finalize %q %v", out, e)
	}
	check(nas, p.Port, true)
	check(nas, c.Port, false)
	timer := "/run/guard-test/cu-chi-rollback-" + p.Operation + ".timer"
	if out, e := exec.CommandContext(ctx, "nsenter", "-t", "1", "-n", "/bin/bash", timer).CombinedOutput(); e != nil {
		t.Fatalf("timer rollback: %v: %s", e, out)
	}
	check(nas, p.Port, false)
	check(nas, c.Port, true)
	check(other, c.Port, false)

	p.Operation = "00000000-0000-4000-8000-000000000005"
	p.RestrictSSH = false
	apply(p, "")
	check(other, p.Port, true)
	check(nas, c.Port, false)
	c.Port = p.Port
	p.Operation = "00000000-0000-4000-8000-000000000006"
	p.Enabled, p.Port, p.PreviousSource = false, 22, ""
	apply(p, "")
	check(nas, c.Port, false)
	check(nas, 22, true)
	check(other, 22, true)
}
