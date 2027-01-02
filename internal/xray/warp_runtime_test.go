package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/egress"
)

// Requires the gateway fixture (wg, dnsd, curl), Python and the pinned Xray image.
// All processes share a network namespace with only loopback and a test peer.
// Aliases for the real resolvers and peer exist only inside this namespace.
func TestXHTTPWarpPackets(t *testing.T) {
	fixture := os.Getenv("XRAY_WARP_TEST_IMAGE")
	if fixture == "" {
		t.Skip("set XRAY_WARP_TEST_IMAGE for isolated WireGuard packet acceptance")
	}
	for _, mode := range []string{"warp", "outbound"} {
		t.Run(mode, func(t *testing.T) { xhttpWireGuardPackets(t, fixture, mode) })
	}
}

func xhttpWireGuardPackets(t *testing.T, fixture, mode string) {
	local, remote := awg.NewKeys(), awg.NewKeys()
	redact := strings.NewReplacer(local.Private, "[redacted]", remote.Private, "[redacted]")
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", args[0], err, redact.Replace(string(b)))
		}
		return strings.TrimSpace(string(b))
	}
	prefix := fmt.Sprintf("cuchi-xhttp-wg-%d", time.Now().UnixNano())
	ns, server, client := prefix+"-ns", prefix+"-server", prefix+"-client"
	t.Cleanup(func() {
		if t.Failed() {
			for _, name := range []string{ns, server, client} {
				b, _ := exec.Command("docker", "inspect", "-f", "{{.State.Status}} (exit {{.State.ExitCode}})", name).CombinedOutput()
				t.Logf("%s: %s", name, b)
			}
		}
		exec.Command("docker", "rm", "-f", client, server, ns).Run()
	})
	// Pull pinned images before launching the isolated fixture on clean CI.
	helper := os.Getenv("WARP_CHECK_PYTHON_IMAGE")
	if helper == "" {
		t.Fatal("set WARP_CHECK_PYTHON_IMAGE for XHTTP UDP DNS acceptance")
	}
	for _, image := range []string{Image, helper} {
		if exec.CommandContext(t.Context(), "docker", "image", "inspect", image).Run() != nil {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			err := exec.CommandContext(ctx, "docker", "pull", image).Run()
			cancel()
			if err != nil {
				t.Fatalf("pull pinned image: %v", err)
			}
		}
	}
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	profile := warpProfile(t, local, remote)
	port := 2408
	if mode == "outbound" {
		var err error
		profile, err = egress.NewOutbound(local.Private, remote.Public, "192.0.2.21", "172.30.0.2/32")
		if err != nil {
			t.Fatal(err)
		}
		port = 51820
	}
	peer := fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = %d\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", remote.Private, port, local.Public, profile.Address)
	peerFile := write("peer.conf", []byte(peer))
	setup := `ip link add wg0 type wireguard
wg setconf wg0 /peer.conf
ip addr add 172.16.0.1/32 dev wg0
ip link set wg0 mtu 1280 up
ip route add ` + profile.Address + ` dev wg0
ip addr add 192.0.2.21/32 dev lo
ip addr add 162.159.192.1/32 dev lo
ip addr add 10.77.0.8/32 dev lo
mkdir /tmp/www
echo through-warp >/tmp/www/index.html
httpd -p 9090 -h /tmp/www
printf 'example.com 162.159.192.1\nprivate.example 10.77.0.8\n' >/tmp/dns.conf
for host in test backup google offline secondary primary; do
    echo "$host.example 162.159.192.1" >>/tmp/dns.conf
done
for resolver in 1.1.1.1 1.0.0.1 8.8.8.8; do
    ip addr add "$resolver/32" dev lo
    dnsd -d -i "$resolver" -c /tmp/dns.conf
done
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 9090 -j ACCEPT
iptables -A INPUT -i wg0 -p udp --dport 53 -j ACCEPT
iptables -A INPUT -i wg0 -p tcp --dport 9090 -j ACCEPT`
	run("run", "--pull=never", "-d", "--name", ns, "--network=none", "--cap-drop=ALL", "--cap-add=NET_ADMIN", "--cap-add=NET_BIND_SERVICE", "--read-only", "--tmpfs", "/tmp:mode=1777", "-v", peerFile+":/peer.conf:ro", "--entrypoint", "sleep", fixture, "180")
	run("exec", ns, "sh", "-ec", setup)
	k := Generate()
	const domain = "site.example"
	id, probe := ClientID([]byte(k.Private), "device"), ClientID([]byte(k.Private), "probe")
	config, _, err := XHTTPWarpConfigs(domain, k.Short, probe, []string{id}, profile)
	if err != nil {
		t.Fatal(err)
	}
	// Connect to the unmodified VLESS/XHTTP backend on loopback; Caddy is
	// outside the scope of this egress test.
	outbound := xhttpOutbound("127.0.0.1", 8081, id, domain, k.Short)
	stream := outbound["streamSettings"].(object)
	delete(stream, "tlsSettings")
	stream["security"] = "none"
	// Match the health probe's loopback SOCKS5 listener, including UDP.
	probeCfg := probeConfig(outbound)
	probeCfg["inbounds"].([]object)[0]["settings"] = object{"udp": true, "ip": "127.0.0.1"}
	clientConfig, err := json.Marshal(probeCfg)
	if err != nil {
		t.Fatal(err)
	}
	start := func(name string, cfg []byte) {
		t.Helper()
		file := write(name+".json", cfg)
		run("run", "--pull=never", "-d", "--name", name, "--network=container:"+ns, "--user=65532:65532", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--read-only", "-v", file+":/config.json:ro", Image, "run", "-c", "/config.json")
	}
	start(server, config)
	start(client, clientConfig)
	curl := func(host string, success bool) {
		t.Helper()
		script := `curl -fsS --noproxy '' --max-time 4 --socks5-hostname 127.0.0.1:1080 "http://$1:9090/"`
		if success {
			if host == "test.example" { // allow time for the test client to start
				script = strings.Replace(script, "-fsS", "-fsS --retry 2 --retry-connrefused", 1)
			}
			if got := run("exec", ns, "sh", "-ec", script, "--", host); got != "through-warp" {
				t.Fatalf("incomplete response for %s", host)
			}
		} else {
			run("exec", ns, "sh", "-ec", "if "+script+"; then exit 1; fi", "--", host)
		}
	}
	// Run the actual health checker in the client network namespace.
	// The OUTPUT counters below also catch direct queries to our aliases.
	source, err := os.ReadFile("../deployer/warp_dns.py")
	if err != nil {
		t.Fatal(err)
	}
	script := write("warp_dns.py", source)
	checkDNS := func(want string) {
		t.Helper()
		got := run("run", "--rm", "--pull=never", "--network=container:"+ns, "--user=65532:65532", "--cap-drop=ALL",
			"--security-opt=no-new-privileges", "--read-only", "-v", script+":/probe.py:ro", "--entrypoint", "python3", helper, "-I", "-S", "/probe.py")
		if got != want {
			t.Fatalf("unexpected UDP DNS results through XHTTP: got %q, want %q", got, want)
		}
	}
	curl("test.example", true)
	checkDNS("1.1.1.1=ok\n1.0.0.1=ok\n8.8.8.8=ok")
	curl("1.1.1.1", true)
	curl("10.77.0.8", false)
	run("exec", ns, "sh", "-ec", `iptables -nvxL INPUT | awk 'NR==3 {d=$1} NR==4 {h=$1} END {exit !(d>0 && h>0)}'`)
	stats := run("exec", server, "/usr/local/bin/xray", "api", "statsquery", "--server="+StatsAddress, "-timeout", "2", "-pattern", "user>>>")
	if !strings.Contains(stats, StatsLabel(id)) || strings.Contains(stats, StatsLabel(probe)) {
		t.Fatal("incorrect user counter labels")
	}
	// Use uncached names and a single four-second request at each step.
	// Drop the whole resolver address, not just its DNS port. The numeric
	// service on the peer must stay reachable even when all DNS is lost.
	block := func(op, address string) {
		t.Helper()
		run("exec", ns, "iptables", op, "INPUT", "-i", "wg0", "-d", address, "-j", "DROP")
	}
	block("-I", "1.1.1.1")
	curl("backup.example", true)
	block("-I", "1.0.0.1")
	curl("google.example", true)
	checkDNS("1.1.1.1=timeout\n1.0.0.1=timeout\n8.8.8.8=ok")
	curl("private.example", false)
	block("-I", "8.8.8.8")
	curl("offline.example", false)
	curl("162.159.192.1", true)
	block("-D", "1.0.0.1")
	curl("secondary.example", true)
	block("-I", "1.0.0.1")
	block("-D", "1.1.1.1")
	curl("primary.example", true)
	block("-D", "1.0.0.1")
	block("-D", "8.8.8.8")

	run("exec", ns, "wg", "set", "wg0", "peer", local.Public, "remove")
	curl("1.1.1.1", false)
	checkDNS("1.1.1.1=timeout\n1.0.0.1=timeout\n8.8.8.8=timeout")
	run("exec", ns, "sh", "-ec", `iptables -nvxL OUTPUT | awk 'NR==3 {d=$1} NR==4 {h=$1} END {exit !(NR>=4 && d==0 && h==0)}'`)
	// A direct exit would work, so the failed request proves no fail-open.
	run("exec", ns, "curl", "-fsS", "--max-time", "2", "http://1.1.1.1:9090/")
}
