package deployer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

func TestSiteDNS(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	if !domainMatches([]netip.Addr{ip}, ip) || !domainMatches([]netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}, ip) {
		t.Fatal("A record refused")
	}
	for _, bad := range [][]netip.Addr{nil, {netip.MustParseAddr("192.0.2.2")}, {ip, netip.MustParseAddr("2001:db8::1")}, {ip, netip.MustParseAddr("192.0.2.3")}} {
		if domainMatches(bad, ip) {
			t.Fatal("inconsistent DNS accepted")
		}
	}
	if out, err := exec.Command("bash", "-n", "-c", xhttpApply).CombinedOutput(); err != nil {
		t.Fatalf("installer syntax: %v %s", err, out)
	}
}

func TestXHTTPCheckEgress(t *testing.T) {
	_, after, ok := strings.Cut(xhttpApply, "check_egress() {")
	check, _, end := strings.Cut(after, "\nverified=false")
	if !ok || !end {
		t.Fatal("missing egress check")
	}
	script := `set -euo pipefail
pid=42
egress=$1
nsenter() {
 [[ "$*" == *"--socks5-hostname 127.0.0.1:1080"* ]] || return 1
 case "${!#}" in
 https://1.0.0.1/cdn-cgi/trace) [[ $egress == warp ]] || return 1; printf '%s\n' warp=on;;
 https://1.1.1.1/cdn-cgi/trace) [[ $egress == warp && $trace_result != down ]] || return 1; printf '%s\n' "$trace_result";;
 https://example.org/) [[ $web_result == ok ]];;
 *) return 1;;
 esac
}
trace_result=$2
web_result=$3
check_egress() {` + check + "\ncheck_egress"
	for _, tt := range []struct {
		mode, trace, web string
		pass             bool
	}{
		{"direct", "", "ok", true}, {"warp", "warp=on", "ok", true}, {"warp", "warp=plus", "ok", true},
		{"warp", "warp=on", "failed", false}, {"warp", "warp=off", "ok", false}, {"warp", "notwarp=on", "ok", false},
		{"warp", "down", "ok", true}, {"warp", "warp=online", "ok", false}, {"warp", "", "ok", false},
	} {
		out, err := exec.Command("bash", "-c", script, "--", tt.mode, tt.trace, tt.web).CombinedOutput()
		if (err == nil) != tt.pass || len(out) != 0 {
			t.Errorf("%+v exit=%v output bytes=%d", tt, err, len(out))
		}
	}
}

func TestXHTTPBusyLeavesRuntimeAlone(t *testing.T) {
	before, _, ok := strings.Cut(xhttpApply, "# shellcheck")
	if !ok {
		t.Fatal("expected lock before deployment")
	}
	script := "flock(){ [[ $* == '-w 5 9' ]] && return 1; return 0; }\n" + strings.Replace(before, "/run/lock/cuchi-xray.lock", "/dev/null", 1)
	out, err := exec.Command("bash", "-c", script, "--", "fixture", "19", "image", "web", "www.example.com").CombinedOutput()
	if err == nil || strings.TrimSpace(string(out)) != "CUCHI_ERROR_xhttp_busy" {
		t.Fatalf("unexpected busy result: %v %q", err, out)
	}
}

func TestXHTTPPreflight(t *testing.T) {
	const script = `
systemctl() { [[ "$MODE" != stopped ]]; }
docker() { echo "$1" >&3; [[ "$MODE" != "$1" ]]; }
timeout() {
    [[ "$1 $2 $3" == "-k 1 4" ]] || return 2
    shift 3
    "$@"
}
exec 3>&1
` + xhttpPreflight
	for _, tt := range []struct {
		mode, want string
		failed     bool
	}{
		{"stopped", "CUCHI_XHTTP_READY", false},
		{"empty", "info ps CUCHI_XHTTP_READY", false},
		{"info", "info CUCHI_ERROR_docker_unavailable", true},
		{"ps", "info ps CUCHI_ERROR_docker_unavailable", true},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			cmd := exec.Command("/bin/bash", "-c", script)
			cmd.Env = append(os.Environ(), "MODE="+tt.mode)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tt.failed || strings.Join(strings.Fields(string(out)), " ") != tt.want {
				t.Fatalf("preflight %q: %v", out, err)
			}
		})
	}
}

func fixtureTLS(t *testing.T, root, domain string, controls ...string) []byte {
	t.Helper()
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca.Subject = pkix.Name{CommonName: "Fixture local CA"}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, DNSNames: []string{domain}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf.Subject = pkix.Name{CommonName: domain}
	for _, host := range controls {
		if ip := net.ParseIP(host); ip != nil {
			leaf.IPAddresses = append(leaf.IPAddresses, ip)
		} else {
			leaf.DNSNames = append(leaf.DNSNames, host)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, typ string, b []byte) []byte {
		data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b})
		// Parent directory is private. The disposable Caddy UID reads file mounts.
		if err := os.WriteFile(filepath.Join(root, name), data, 0644); err != nil {
			t.Fatal(err)
		}
		return data
	}
	write("site.key", "PRIVATE KEY", encoded)
	write("site.pem", "CERTIFICATE", der)
	return write("root.pem", "CERTIFICATE", caDER)
}

// A disposable named Docker network, an ephemeral test CA and loopback-only
// port replace public DNS, ACME and the host's public listener. The installer,
// container users, pinned images and both probes are exercised in CI.
func TestXHTTPDeployment(t *testing.T) {
	if os.Getenv("XHTTP_DEPLOY_TEST") != "true" {
		t.Skip("requires disposable Docker runner")
	}
	const domain = "clock.example"
	root := t.TempDir()
	id := cryptobox.ID()
	prefix := "test-" + id[:8] + "-"
	backend, site := prefix+"xray", prefix+"site"
	ca := fixtureTLS(t, root, domain)
	k := xray.Generate()
	probe := cryptobox.ID()
	config := siteConfig(domain, k.Short)
	if !strings.Contains(config, "disable_http_challenge") || strings.Contains(config, "{{") {
		t.Fatal("invalid ACME site configuration")
	}
	script := strings.ReplaceAll(xhttpApply, "cuchi-", prefix)
	script = script[:strings.Index(script, "base=")] + "base=\"$7/node\"\n" + script[strings.Index(script, "backend="):]
	script = script[:strings.Index(script, "exec 9>")] + script[strings.Index(script, "docker info"):]

	script = strings.Replace(script, `if ! exists "$site" &&`, `if false &&`, 1)
	script = strings.Replace(script, `-p 443:8443/tcp`, `-p 127.0.0.1::8443/tcp`, 1)
	script = strings.Replace(script, `web_args=(`, `web_args=(-v "$7/site.key:/fixture/site.key:ro" -v "$7/site.pem:/fixture/site.pem:ro" `, 1)
	script = strings.Replace(script, `--resolve "$domain:443:127.0.0.1"`, `--cacert "$7/root.pem" --connect-to "$domain:443:127.0.0.1:$(docker port "$site" 8443/tcp | cut -d: -f2)"`, 1)
	script = strings.ReplaceAll(script, "--silent", "--silent --show-error")
	script = strings.Replace(script, "{1..60}", "{1..8}", 1)
	if runtime.GOOS == "darwin" {
		// Docker Desktop runs containers inside a VM. Use its network namespace
		// through Docker, and let the file-sharing layer translate file ownership.
		script = strings.Replace(script, "chown 65532:65532", "chmod 644", 1)
		script = strings.Replace(script, "install -d -o 65532 -g 65532 -m 700", "install -d -m 777", 1)
		script = strings.Replace(script, `nsenter -n -t "$pid" curl`, `docker run --rm --network "container:$site" cuchi-firewall-fixture:local curl`, 1)
	}
	run := func(code string, args ...string) *exec.Cmd {
		argv := append([]string{"bash", "-c", code, "--"}, args...)
		if runtime.GOOS == "linux" {
			return exec.Command("sudo", argv...)
		}
		return exec.Command(argv[0], argv[1:]...)
	}
	t.Cleanup(func() {
		for _, c := range []string{site, site + "-previous", backend, backend + "-previous", backend + "-probe"} {
			exec.Command("docker", "rm", "-f", c).Run()
		}
		exec.Command("docker", "network", "rm", prefix+"xhttp").Run()
		run(`rm -rf "$1/node"`, root).Run()
	})
	// Validate the real ACME file before substituting the fixture certificate.
	cmd := exec.Command("docker", "run", "--rm", "--network", "none", "-i", siteImage, "caddy", "validate", "--adapter", "caddyfile", "--config", "-")
	cmd.Stdin = strings.NewReader(config)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Caddy validation %s", out)
	}
	config = config[:strings.Index(config, "    tls {")] + "    tls /fixture/site.pem /fixture/site.key\n" + config[strings.Index(config, "    @xhttp "):]
	config = strings.ReplaceAll(config, "cuchi-xray", backend)
	apply := func(rev string, users []string, broken bool) {
		t.Helper()
		server, client, err := xray.XHTTPConfigs(domain, k.Short, probe, users)
		if err != nil {
			t.Fatal(err)
		}
		caLines, _ := json.Marshal(strings.Split(strings.TrimSpace(string(ca)), "\n"))
		client = bytes.Replace(client, []byte(`"tlsSettings":{`), []byte(`"tlsSettings":{"certificates":[{"usage":"verify","certificate":`+string(caLines)+`}],`), 1)
		if broken {
			client = bytes.ReplaceAll(client, []byte(probe), []byte(cryptobox.ID()))
		} else if len(users) > 0 {
			// Simulate actual device traffic on the existing test request.
			client = bytes.Replace(client, []byte(probe), []byte(users[0]), 1)
		}
		data, err := siteArchive(server, client, config)
		if err != nil {
			t.Fatal(err)
		}
		install := run(script, id, rev, xray.Image, siteImage, domain, "direct", root)
		install.Stdin = bytes.NewReader(data)
		out, err := install.CombinedOutput()
		if broken {
			if err == nil || !bytes.Contains(out, []byte("CUCHI_ERROR_xhttp_proxy_failed")) {
				t.Fatalf("expected failed XHTTP probe: %v %s", err, out)
			}
		} else if err != nil || !bytes.Contains(out, []byte("CUCHI_XHTTP_OK")) {
			t.Fatalf("apply %s: %v %s", rev, err, out)
		}
	}
	container := func(name string) string {
		b, err := exec.Command("docker", "inspect", "--format", "{{if .State.Running}}{{.Id}}{{end}}", name).Output()
		if err != nil || len(b) < 8 {
			t.Fatalf("%s not running", name)
		}
		return string(b)
	}
	checkBudget := func(name string, limit int64, soft string) {
		t.Helper()
		const fields = "{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.RestartPolicy.Name}} {{range .Config.Env}}{{println .}}{{end}}"
		out, err := exec.Command("docker", "inspect", "--format", fields, name).Output()
		prefix := fmt.Sprintf("%d %d unless-stopped ", limit, limit)
		if err != nil || !strings.HasPrefix(string(out), prefix) ||
			!strings.Contains("\n"+strings.TrimPrefix(string(out), prefix), "\nGOMEMLIMIT="+soft+"\n") {
			t.Fatalf("unexpected resource policy for %s", name)
		}
	}
	apply("1", nil, false)
	checkBudget(site, 384<<20, "256MiB")
	checkBudget(backend, 640<<20, "448MiB")
	checkXrayStats(t, backend, "")
	web := container(site)
	device := cryptobox.ID()
	apply("2", []string{device}, false)
	checkBudget(backend, 640<<20, "448MiB")
	checkXrayStats(t, backend, device)
	active := container(backend)
	if container(site) != web {
		t.Fatal("client update restarted the site")
	}
	apply("3", nil, true)
	if container(backend) != active || container(site) != web {
		t.Fatal("rollback lost the working deployment")
	}
}
