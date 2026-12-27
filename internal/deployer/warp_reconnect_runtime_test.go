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
	settings, keys := awg.NewSettings(), awg.NewKeys()
	wgClient, wgExit := awg.NewKeys(), awg.NewKeys()
	write("egress-mode", "warp\n")
	write("warp-address", "172.16.0.2/32\n")
	write("awg0.conf", settings.Server([]awg.Peer{{Public: keys.Public, PSK: keys.PSK, Address: "10.66.0.2"}}))
	write("probe.conf", settings.Probe(keys))
	write("exit.conf", fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = 51821\n[Peer]\nPublicKey = %s\nAllowedIPs = 172.16.0.2/32\n", wgExit.Private, wgClient.Public))

	network := "warp-reconnect-" + cryptobox.ID()
	reconnectDocker(t, "network", "create", "--internal", network)
	t.Cleanup(func() { exec.Command("docker", "network", "rm", network).Run() })
	start := func(args ...string) string {
		t.Helper()
		base := []string{"run", "-d", "--pull=never", "--network", network, "--cap-drop=ALL", "--cap-add", "NET_ADMIN",
			"--device", "/dev/net/tun", "--read-only", "--tmpfs", "/run", "--tmpfs", "/tmp", "-v", root + ":/config:ro",
			"--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.rp_filter=0", "--sysctl", "net.ipv4.conf.default.rp_filter=0"}
		cid := reconnectDocker(t, append(base, args...)...)
		t.Cleanup(func() { exec.Command("docker", "rm", "-f", cid).Run() })
		for range 50 {
			if exec.CommandContext(t.Context(), "docker", "exec", cid, "test", "-f", "/run/cuchi-ready").Run() == nil {
				return cid
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("test container did not become ready")
		return ""
	}
	// The same HTTP responder is reachable both via the tunnel and on the
	// Docker subnet. Verify which interface received each successful request.
	exit := start("--entrypoint", "sh", image, "-ec", `
ip link add wg0 type wireguard
wg setconf wg0 /config/exit.conf
ip addr add 172.16.0.1/32 dev wg0
ip link set wg0 mtu 1280 up
ip route add 172.16.0.2/32 dev wg0
iptables -A INPUT -i wg0 -p tcp --dport 9090 -j ACCEPT
mkdir /tmp/www
echo received >/tmp/www/test
touch /run/cuchi-ready
exec httpd -f -p 9090 -h /tmp/www`)
	target := reconnectDocker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", exit)
	config := fmt.Sprintf("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s:51821\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", wgClient.Private, wgExit.Public, target)
	write("warp.conf", config)
	// Use the original binaries and egress installer baked into the image.
	cid := start("--network-alias", "cuchi-awg", "--entrypoint", "/usr/local/bin/cuchi-awg", image)
	client := start("--entrypoint", "sh", image, "-ec", `
amneziawg-go -f probe0 >/tmp/awg.log 2>&1 &
for i in $(seq 1 50); do [ -S /run/amneziawg/probe0.sock ] && break; sleep 0.1; done
awg setconf probe0 /config/probe.conf
ip addr add 10.66.0.2/32 dev probe0
ip link set probe0 mtu 1280 up
ip route add "$1/32" dev probe0
touch /run/cuchi-ready
wait`, "--", target)
	inspect := func(cmd string) string { return reconnectDocker(t, "exec", cid, "sh", "-ec", cmd) }
	url := "http://" + target + ":9090/test"
	transfer := func() {
		t.Helper()
		const packets = `iptables -nvx -L INPUT | awk '/ACCEPT.*wg0/ {print $1}'`
		prev := reconnectDocker(t, "exec", exit, "sh", "-ec", packets)
		got := reconnectDocker(t, "exec", client, "curl", "-fsS", "--max-time", "5", "--retry", "1", url)
		if got != "received" || prev == reconnectDocker(t, "exec", exit, "sh", "-ec", packets) {
			t.Fatal("client traffic did not cross the WG tunnel")
		}
	}
	_, body, ok := strings.Cut(warpReconnect, `docker exec "$cid" sh -ec '`)
	body, _, end := strings.Cut(body, `' >/dev/null`)
	if !ok || !end {
		t.Fatal("missing AWG reconnect command")
	}
	const state = `awg show awg0 public-key; awg show awg0 peers; wg show warp0 public-key; wg show warp0 peers
cat /run/cuchi-egress-mode; ip route show table 200; ip rule show; iptables -S; iptables -t nat -S`
	const port = "wg show warp0 listen-port"
	const forwarded = `iptables -nvx -L CUCHI-EGRESS | awk '/ACCEPT/ {print $1}'`
	transfer()
	before, old, count := inspect(state), inspect(port), inspect(forwarded)
	inspect(body)
	if before != inspect(state) || old == inspect(port) || count == "" || count == "0" || count != inspect(forwarded) {
		t.Fatal("healthy reconnect failed to rebind or rewrote the forwarding chain")
	}
	transfer()

	// Drop the first handshake response, then restore reachability. An
	// unestablished session must reconnect without reinstalling iptables.
	inspect(`iptables -I INPUT -i eth0 -p udp --sport 51821 -j DROP
wg setconf warp0 /config/warp.conf
sleep 0.3
test "$(wg show warp0 latest-handshakes | cut -f2)" = 0
iptables -D INPUT -i eth0 -p udp --sport 51821 -j DROP`)
	old, count = inspect(port), inspect(forwarded)
	inspect(body)
	if before != inspect(state) || old == inspect(port) || count != inspect(forwarded) {
		t.Fatal("stale session refresh touched AWG policy or failed to rebind")
	}
	transfer()

	// Recover a previous interrupted guard, route loss, and interface loss.
	for _, damage := range []string{"iptables -I FORWARD 1 -i awg0 -j DROP", "ip rule del pref 100", "ip link del warp0"} {
		inspect(damage)
		inspect(body)
		if before != inspect(state) {
			t.Fatalf("runtime policy not restored after %s", damage)
		}
		transfer()
	}
	// Force the installed wg setconf to fail after the temporary guard.
	// Even a target reachable on eth0 must be inaccessible to the client.
	inspect("ip link del warp0")
	write("warp.conf", config+"Invalid = yes\n")
	if exec.CommandContext(t.Context(), "docker", "exec", cid, "sh", "-ec", body).Run() == nil {
		t.Fatal("installer failure reported as a successful reconnect")
	}
	if !strings.Contains(inspect("ip route show table 200"), "unreachable default") ||
		inspect("iptables -S FORWARD | sed -n 2p") != "-A FORWARD -i awg0 -j DROP" {
		t.Fatal("repair failure lost forwarding or routing protection")
	}
	if reconnectDocker(t, "exec", cid, "curl", "-fsS", "--max-time", "3", url) != "received" ||
		exec.CommandContext(t.Context(), "docker", "exec", client, "curl", "-fsS", "--max-time", "2", url).Run() == nil {
		t.Fatal("could not rule out a fallback to eth0")
	}
	write("warp.conf", config)
	inspect(body)
	if before != inspect(state) {
		t.Fatal("retry after failed installer left a stale guard or changed identities")
	}
	transfer()
}
