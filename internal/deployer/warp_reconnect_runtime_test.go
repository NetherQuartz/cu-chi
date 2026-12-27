package deployer

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

func reconnectDocker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "docker", args...).Output()
	if err != nil {
		t.Fatalf("docker %s: %v", args[0], err)
	}
	return strings.TrimSpace(string(out))
}

// Use the pinned binaries on a network with no external route. Only the
// backend process should restart. Neither the website nor credentials change.
func TestXHTTPDeploymentWarpReconnect(t *testing.T) {
	if os.Getenv("XHTTP_DEPLOY_TEST") != "true" {
		t.Skip("requires disposable Docker runner")
	}
	root, file := reconnectFixture(t, "warp")
	id := cryptobox.ID()
	prefix := "reconnect-" + id[:8] + "-"
	backend, site, network := prefix+"xray", prefix+"site", prefix+"xhttp"
	label := "io.cuchi.xhttp=" + id
	reconnectDocker(t, "network", "create", "--internal", "--label", label, network)
	t.Cleanup(func() {
		exec.Command("docker", "rm", "-f", site, backend).Run()
		exec.Command("docker", "network", "rm", network).Run()
	})
	for _, image := range []string{siteImage, xray.Image} {
		if exec.CommandContext(t.Context(), "docker", "image", "inspect", image).Run() != nil {
			reconnectDocker(t, "pull", image)
		}
	}
	start := func(name string, args ...string) string {
		return reconnectDocker(t, append([]string{"run", "-d", "--name", name, "--network", network, "--label", label, "--cap-drop=ALL", "--user=65532:65532", "--read-only"}, args...)...)
	}
	webID := start(site, "--tmpfs", "/config:uid=65532,gid=65532", "--tmpfs", "/data:uid=65532,gid=65532", siteImage, "caddy", "file-server", "--root", "/srv", "--listen", ":8443")
	xID := start(backend, "--label", "io.cuchi.release=release.abcdefgh", "-v", file+":/config.json:ro", xray.Image, "run", "-c", "/config.json")
	started := func(cid string) string {
		return reconnectDocker(t, "inspect", "-f", "{{.State.Running}} {{.State.StartedAt}}", cid)
	}
	beforeX, beforeWeb := started(xID), started(webID)
	script := strings.NewReplacer("cuchi-xhttp", network, "cuchi-site", site, "cuchi-xray", backend).Replace(reconnectTestScript())
	if runtime.GOOS == "darwin" {
		script = "flock(){ return 0; }\n" + script
	}
	cmd := exec.CommandContext(t.Context(), "bash", "-c", script, "--", id, "xhttp", "7", xray.Image, siteImage, root)
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "WARP_RECONNECT_OK\n" {
		t.Fatalf("restart failed: %v, output bytes: %d", err, len(out))
	}
	if afterX := started(xID); !strings.HasPrefix(afterX, "true ") || afterX == beforeX || beforeWeb != started(webID) {
		t.Fatal("expected only the WARP backend to restart")
	}
}

// Run the inner reconnect command on the real Linux runtime if a local AWG
// image is supplied. No peer can leave the isolated Docker network.
func TestAWGWarpReconnectRuntime(t *testing.T) {
	image := os.Getenv("WARP_TEST_IMAGE")
	if image == "" {
		t.Skip("requires local AWG runtime image")
	}
	root := warpFixtureDir(t)
	write := func(file, data string) {
		if err := os.WriteFile(filepath.Join(root, file), []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("egress-mode", "warp\n")
	write("warp-address", "172.16.0.2/32\n")
	write("warp.conf", fmt.Sprintf("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.2:2408\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", awg.NewKeys().Private, awg.NewKeys().Public))
	write("awg0.conf", awg.NewSettings().Server(nil))
	// A local gateway image can also provide the required AWG and WG tools.
	// Exercise the exact server entrypoint and egress rules from this checkout.
	scripts, err := filepath.Abs("../../deploy/awg")
	if err != nil {
		t.Fatal(err)
	}
	cid := reconnectDocker(t, "run", "-d", "--pull=never", "--network", "none", "--cap-drop=ALL", "--cap-add", "NET_ADMIN",
		"--device", "/dev/net/tun", "--read-only", "--tmpfs", "/run", "--tmpfs", "/tmp", "-v", root+":/config:ro",
		"-v", scripts+"/entrypoint.sh:/usr/local/bin/cuchi-awg:ro", "-v", scripts+"/egress.sh:/usr/local/bin/cuchi-egress:ro",
		"--entrypoint", "/usr/local/bin/cuchi-awg", image)
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", cid).Run() })
	for range 25 {
		if exec.CommandContext(t.Context(), "docker", "exec", cid, "test", "-f", "/run/cuchi-ready").Run() == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	inspect := func(cmd string) string { return reconnectDocker(t, "exec", cid, "sh", "-ec", cmd) }
	const state = `awg show awg0 public-key; wg show warp0 public-key; cat /run/cuchi-egress-mode; ip route show table 200`
	const port = "wg show warp0 listen-port"
	inspect("wg set warp0 listen-port 10001")
	before, old := inspect(state), inspect(port)
	_, body, ok := strings.Cut(warpReconnect, `docker exec "$cid" sh -ec '`)
	body, _, end := strings.Cut(body, `' >/dev/null`)
	if !ok || !end {
		t.Fatal("missing AWG reconnect command")
	}
	inspect(body)
	if before != inspect(state) || old == inspect(port) {
		t.Fatal("WARP rebind or key preservation failed")
	}
	inspect("ip link del warp0")
	inspect(body)
	if before != inspect(state) || !strings.Contains(before, "unreachable default") {
		t.Fatal("missing WARP interface or forwarding protection")
	}
}
