package deployer

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
)

// A Linux bind mount keeps the runner UID. Container UID 0 without
// DAC_OVERRIDE needs read and search permission even on test fixtures.
// Only mount this child. Its private parent still protects it on the host.
func warpFixtureDir(t *testing.T) string {
	t.Helper()
	child := filepath.Join(t.TempDir(), "config")
	if err := os.Mkdir(child, 0755); err != nil {
		t.Fatal(err)
	}
	return child
}

// Optional real-packet test. Both images must already be present. The
// disposable Docker network has no public interface. One TLS/DNS fixture
// accepts only traffic originating from the synthetic AWG peer.
func TestWarpCheckAWGClient(t *testing.T) {
	image, helper := os.Getenv("WARP_TEST_IMAGE"), os.Getenv("WARP_CHECK_PYTHON_IMAGE")
	if image == "" || helper == "" {
		t.Skip("requires local AWG and Python 3 Docker images")
	}
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", args...).Output()
		if err != nil {
			t.Fatalf("docker %s: %v", args[0], err)
		}
		return strings.TrimSpace(string(out))
	}
	prefix := "probe-awg-" + cryptobox.ID()[:8]
	service := prefix + "-service"
	run("network", "create", "--internal", prefix)
	t.Cleanup(func() {
		exec.Command("docker", "rm", "-f", service, prefix+"-controls", prefix+"-probe").Run()
		exec.Command("docker", "network", "rm", prefix).Run()
	})
	dir := warpFixtureDir(t)
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	fixtureTLS(t, dir, "checkip.amazonaws.com", "www.apple.com", "connectivitycheck.gstatic.com", "1.1.1.1", "1.0.0.1", "8.8.8.8")
	settings, keys := awg.NewSettings(), awg.NewKeys()
	write("awg0.conf", settings.Server([]awg.Peer{{Public: keys.Public, PSK: keys.PSK, Address: awg.ProbeAddress}}))
	write("probe.conf", settings.Probe(keys))
	write("warp-check.sh", strings.Replace(warpAWGScript(), "curl -q", "curl -q --cacert /config/root.pem", 1))
	base := []string{"run", "--pull=never", "--network", prefix, "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--read-only", "--tmpfs", "/run", "--tmpfs", "/tmp", "-v", dir + ":/config:ro"}
	run(append(base, "-d", "--name", service, "--network-alias", "cuchi-awg", image)...)
	run("exec", service, "sh", "-ec", `for n in $(seq 1 50); do
        if [ -f /run/cuchi-ready ]; then
            for addr in 1.1.1.1 1.0.0.1 8.8.8.8; do ip addr add "$addr/32" dev awg0; done
            exit 0
        fi
        sleep 0.1
    done
    exit 1`)
	write("control.py", `import http.server, socket, ssl, threading
def dns(addr):
    sock=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((addr,53))
    while True:
        packet, src=sock.recvfrom(1024)
        if src[0]!="10.66.255.254": continue
        question=packet[12:packet.index(b"\x00",12)+5]
        reply=packet[:2]+bytes.fromhex("81800001000100000000")+question+bytes.fromhex("c00c000100010000003c000408080808")
        sock.sendto(reply,src)
for ip in ("1.1.1.1","1.0.0.1","8.8.8.8"):
    threading.Thread(target=dns,args=(ip,),daemon=True).start()
class Control(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.client_address[0]!="10.66.255.254": self.send_error(403);return
        body={"/resolve?name=example.com&type=A":b"ok","/cdn-cgi/trace":b"ip=192.0.2.14\nwarp=on\n", "/":b"198.51.100.11\n",
              "/library/test/success.html":b"<body>Success</body>","/generate_204":b""}[self.path]
        self.send_response(200 if body else 204)
        if body: self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
httpd=http.server.ThreadingHTTPServer(("0.0.0.0",443),Control)
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/config/site.pem","/config/site.key")
httpd.socket=ctx.wrap_socket(httpd.socket,server_side=True)
open("/tmp/ready","w").close()
httpd.serve_forever()
`)
	run("run", "--pull=never", "--name", prefix+"-controls", "-d", "--network", "container:"+service, "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--read-only", "--tmpfs", "/tmp", "-v", dir+":/config:ro", "--entrypoint", "python3", helper, "-I", "-B", "/config/control.py")
	run("exec", prefix+"-controls", "sh", "-ec", `for n in $(seq 1 50); do
        [ ! -f /tmp/ready ] || exit 0
        sleep 0.1
    done
    exit 1`)
	probe := func(result, cause string, passed int) WarpCheck {
		t.Helper()
		out := run(append(base, "--rm", "--log-driver", "none", "--name", prefix+"-probe", "--entrypoint", "/bin/sh", image, "/config/warp-check.sh")...)
		got := warpEvidence(out)
		if got.Result != result || got.Tested != 3 || got.Passed != passed || got.Diagnostics == nil || got.Diagnostics.Cause != cause {
			t.Fatalf("want %s/%s/%d, got %+v (%q)", result, cause, passed, got, out)
		}
		return got
	}
	good := probe("ok", "healthy", 3)
	if good.TraceIP != "192.0.2.14" || good.ExternalIP != "198.51.100.11" || good.Diagnostics.HTTPS["numeric"] != "ok" {
		t.Fatal(good)
	}
	for _, v := range good.Diagnostics.DNS {
		if v != "ok" {
			t.Fatal(good.Diagnostics)
		}
	}
	managed := func(ip string) *exec.Cmd {
		args := append(base, "--rm", "--log-driver", "none", "--name", prefix+"-probe",
			"--env", "CUCHI_EXPECT_WARP=outbound:"+ip, "--env", "CURL_CA_BUNDLE=/config/root.pem",
			"--entrypoint", "/usr/local/bin/cuchi-probe", image)
		return exec.CommandContext(t.Context(), "docker", args...)
	}
	// The AWS and Cloudflare observations in this fixture disagree. Even
	// a positive trace must not hide a second unexpected exit address.
	if managed("192.0.2.14").Run() == nil {
		t.Fatal("managed exit accepted contradictory authenticated responses")
	}
	// The three numeric controls have distinct routes in this fixture.
	filter := func(match string) {
		t.Helper()
		run("exec", service, "sh", "-ec", "iptables -I INPUT 1 -i awg0 "+match+" -j DROP")
	}
	filter("-d 1.1.1.1")
	alt := probe("ok", "healthy", 3)
	if alt.Diagnostics.HTTPS["trace_alt"] != "ok" || alt.Diagnostics.DNS["1.1.1.1"] != "timeout" {
		t.Fatal(alt.Diagnostics)
	}
	filter("-d 1.0.0.1")
	google := probe("data", "trace", 3)
	if google.Diagnostics.DNS["8.8.8.8"] != "ok" || google.TraceIP != "" {
		t.Fatal(google.Diagnostics)
	}
	// With the two traces blocked the AWS check must still use tunnel DNS.
	if err := managed("198.51.100.11").Run(); err != nil {
		t.Fatal("managed exit could not verify the AWS address through AWG", err)
	}
	filter("-p udp --dport 53")
	if dns := probe("data", "dns", 0); dns.Diagnostics.HTTPS["numeric"] != "ok" {
		t.Fatal(dns.Diagnostics)
	}
	filter("-d 8.8.8.8")
	probe("data", "transport", 0)
}
