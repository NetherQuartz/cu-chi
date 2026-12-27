package deployer

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
	fixtureTLS(t, dir, "checkip.amazonaws.com", "www.apple.com", "connectivitycheck.gstatic.com", "1.1.1.1")
	settings, keys := awg.NewSettings(), awg.NewKeys()
	write("awg0.conf", settings.Server([]awg.Peer{{Public: keys.Public, PSK: keys.PSK, Address: awg.ProbeAddress}}))
	write("probe.conf", settings.Probe(keys))
	write("warp-check.sh", strings.Replace(warpAWGScript(), "curl -q", "curl -q --cacert /config/root.pem", 1))
	base := []string{"run", "--pull=never", "--network", prefix, "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--read-only", "--tmpfs", "/run", "--tmpfs", "/tmp", "-v", dir + ":/config:ro"}
	run(append(base, "-d", "--name", service, "--network-alias", "cuchi-awg", image)...)
	run("exec", service, "sh", "-ec", `for n in $(seq 1 50); do
        [ ! -f /run/cuchi-ready ] || exec ip addr add 1.1.1.1/32 dev awg0
        sleep 0.1
    done
    exit 1`)
	write("control.py", `import http.server, socket, ssl, threading
sock=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("1.1.1.1",53))
def dns():
    while True:
        packet, src=sock.recvfrom(1024)
        if src[0]!="10.66.255.254": continue
        question=packet[12:packet.index(b"\x00",12)+5]
        reply=packet[:2]+bytes.fromhex("81800001000100000000")+question+bytes.fromhex("c00c000100010000003c000401010101")
        sock.sendto(reply,src)
threading.Thread(target=dns,daemon=True).start()
class Control(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.client_address[0]!="10.66.255.254": self.send_error(403);return
        body={"/cdn-cgi/trace":b"ip=192.0.2.14\nwarp=on\n", "/":b"198.51.100.11\n",
              "/library/test/success.html":b"<body>Success</body>","/generate_204":b""}[self.path]
        self.send_response(200 if body else 204)
        if body: self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
httpd=http.server.ThreadingHTTPServer(("1.1.1.1",443),Control)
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
	out := run(append(base, "--rm", "--log-driver", "none", "--name", prefix+"-probe", "--entrypoint", "/bin/sh", image, "/config/warp-check.sh")...)
	want := WarpCheck{Result: "ok", Passed: 3, Tested: 3, TraceIP: "192.0.2.14", ExternalIP: "198.51.100.11", Controls: []string{"google", "apple", "aws"}}
	if got := warpEvidence(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("incomplete tunneled controls: %+v", got)
	}
}
