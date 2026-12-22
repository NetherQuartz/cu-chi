package gateway

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
)

// Linux-only packet acceptance: ordinary kernel WG -> userspace AWG or Xray -> egress.
// The egress host is reachable directly too, so a fail-open routing bug would
// make the negative tests succeed and fail this test.
func TestGatewayPacketsAndFailClosed(t *testing.T) {
	image, serverImage := os.Getenv("GATEWAY_TEST_IMAGE"), os.Getenv("AWG_TEST_IMAGE")
	if image == "" || serverImage == "" {
		t.Skip("set GATEWAY_TEST_IMAGE and AWG_TEST_IMAGE for real Linux packet acceptance")
	}
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		b, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", args[0], err, b)
		}
		return string(b)
	}
	prefix := fmt.Sprintf("cuchi-gateway-test-%d", time.Now().UnixNano())
	server, client, bridge, egress := prefix+"-server", prefix+"-client", prefix+"-bridge", prefix+"-egress"
	xhttp, reality := prefix+"-xhttp", prefix+"-reality"
	run("network", "create", prefix)
	t.Cleanup(func() {
		if t.Failed() {
			for _, c := range []string{bridge, server, xhttp, reality} {
				b, _ := exec.Command("docker", "logs", c).CombinedOutput()
				t.Logf("%s logs: %s", c, b)
			}
		}
		exec.Command("docker", "rm", "-f", bridge, server, client, egress, xhttp, reality).Run()
		exec.Command("docker", "network", "rm", prefix).Run()
	})
	dir := t.TempDir()
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0644); err != nil {
			t.Fatal(err)
		}
	}
	settings, keys := awg.NewSettings(), awg.NewKeys()
	write("awg0.conf", settings.Server([]awg.Peer{{Public: keys.Public, PSK: keys.PSK, Address: "10.66.0.2"}}))
	if err := os.Mkdir(filepath.Join(dir, "www"), 0755); err != nil {
		t.Fatal(err)
	}
	roots := run("run", "--rm", "--network", "none", "--entrypoint", "cat", image, "/etc/ssl/certs/ca-certificates.crt")
	write("www/payload", strings.Repeat("x", 131072))
	base := []string{"run", "-d", "--network", prefix, "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", "--read-only", "--tmpfs", "/run", "--tmpfs", "/tmp"}
	run(append(append([]string{}, base...), "--name", server, "--sysctl", "net.ipv4.ip_forward=1", "-v", dir+":/config:ro", serverImage)...)
	ip := func(c string) string {
		return strings.TrimSpace(run("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c))
	}
	waitReady := func(c, path string) {
		t.Helper()
		for range 80 {
			if exec.Command("docker", "exec", c, "test", "-f", path).Run() == nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("%s did not become ready", c)
	}
	waitReady(server, "/run/cuchi-ready")
	run(append(append([]string{}, base...), "--name", client, "-v", dir+":/config:ro", "--entrypoint", "sleep", image, "600")...)
	run("run", "-d", "--network", prefix, "--name", egress, "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp", "-v", dir+"/www:/config:ro", "--entrypoint", "httpd", serverImage, "-f", "-p", "9090", "-h", "/config")
	target := ip(egress)
	run("exec", egress, "sh", "-ec", "echo 'fixture.example 192.0.2.3' >/tmp/dns.conf; dnsd -d -p 9053 -c /tmp/dns.conf")
	xhttpProfile, realityProfile := xrayFixtures(t, write, target, roots)
	lan, err := NewLAN("192.168.50.10", ip(client), "192.168.55.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(filepath.Join(dir, "lan"), 0755); err != nil {
		t.Fatal(err)
	}
	write("lan/wg0.conf", lan.ServerConfig)
	write("lan/router-ip", ip(client))
	write("uplink.conf", settings.Client(keys, "10.66.0.2", ip(server), 51820, awg.DefaultSignature()))
	run(append(append([]string{}, base...), "--name", bridge, "--env", "SSL_CERT_FILE=/config/trusted.pem", "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.rp_filter=0", "--sysctl", "net.ipv4.conf.default.rp_filter=0", "--sysctl", "net.ipv6.conf.all.disable_ipv6=1", "-v", dir+":/config:ro", image)...)
	waitReady(bridge, "/run/cuchi-gateway-ready")
	routerConfig := strings.Replace(lan.RouterConfig, "192.168.50.10:51820", ip(bridge)+":51820", 1)
	lines := []string{}
	for _, line := range strings.Split(routerConfig, "\n") {
		if strings.HasPrefix(line, "Address =") || strings.HasPrefix(line, "DNS =") || strings.HasPrefix(line, "MTU =") {
			continue
		}
		lines = append(lines, line)
	}
	write("client.conf", strings.Join(lines, "\n"))

	run("exec", client, "sh", "-ec", `ip link add wg0 type wireguard
wg setconf wg0 /config/client.conf
ip addr add 10.77.0.2/32 dev wg0
ip addr add 192.168.55.9/32 dev lo
ip link set wg0 mtu 1280 up
ip route add "$1/32" dev wg0
ip route add 1.1.1.1/32 dev wg0`, "--", target)
	restart := func() {
		t.Helper()
		run("restart", "-t", "1", bridge)
		waitReady(bridge, "/run/cuchi-gateway-ready")
		// Expire the client handshake immediately instead of waiting for WG's retry timer.
		run("exec", client, "wg", "setconf", "wg0", "/config/client.conf")
	}
	transfer := func(source string) {
		t.Helper()
		run("exec", client, "curl", "--interface", source, "--fail", "--silent", "--show-error", "--retry", "2", "--max-time", "8", "--output", "/tmp/transfer", "http://"+target+":9090/payload")
		data := run("exec", client, "cat", "/tmp/transfer")
		if data != strings.Repeat("x", 131072) {
			t.Fatalf("large transfer: %d bytes", len(data))
		}
	}
	transfer("10.77.0.2")
	transfer("192.168.55.9")
	t.Log("WG -> AWG large transfers passed with router-NAT and routed LAN source")
	if !strings.Contains(run("exec", bridge, "ip", "route", "get", "1.1.1.1"), "dev eth0") {
		t.Fatal("management routing changed")
	}
	if !strings.Contains(run("exec", bridge, "ip6tables", "-S", "FORWARD"), "-P FORWARD DROP") {
		t.Fatal("IPv6 forwarding not blocked")
	}
	checkEgress := func() {
		t.Helper()
		// Check UDP DNS both from the router and from the gateway's bound
		// health-check address, even when CI has no external network.
		bound := strings.TrimSpace(run("exec", bridge, "cat", "/run/uplink-address"))
		for container, src := range map[string]string{client: "10.77.0.2", bridge: strings.TrimSuffix(bound, "/32")} {
			dns := run("exec", container, "dig", "-b", src, "@"+target, "-p", "9053", "fixture.example", "A", "+short", "+time=3", "+tries=2", "+noedns")
			if strings.TrimSpace(dns) != "192.0.2.3" {
				t.Fatalf("DNS over gateway from %s failed", container)
			}
		}
		if os.Getenv("AWG_TEST_EGRESS") != "true" {
			return
		}
		dns := run("exec", client, "dig", "-b", "10.77.0.2", "@1.1.1.1", "example.com", "A", "+short", "+time=5", "+tries=2")
		if strings.TrimSpace(dns) == "" {
			t.Fatal("DNS through both tunnels failed")
		}
		run("exec", client, "curl", "--interface", "10.77.0.2", "--fail", "--silent", "--show-error", "--max-time", "20", "https://1.1.1.1/cdn-cgi/trace")
		run("exec", bridge, "/usr/local/bin/cuchi-gateway-healthcheck")
		t.Log("DNS and HTTPS passed through both tunnels and gateway healthcheck")
	}
	checkEgress()
	deny := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if exec.CommandContext(ctx, "docker", "exec", client, "curl", "--interface", "10.77.0.2", "--fail", "--silent", "--max-time", "3", "http://"+target+":9090/payload").Run() == nil {
			t.Fatal("client traffic bypassed failed uplink")
		}
	}
	run("exec", bridge, "awg", "set", "awg0", "peer", settings.Keys.Public, "remove")
	deny()
	run("exec", bridge, "pkill", "-STOP", "-x", "amneziawg-go")
	run("exec", bridge, "ip", "link", "del", "awg0")
	deny()
	t.Log("Fail-closed passed with absent peer and removed AWG interface")
	// The namespace may now stop with the AWG process; restarting restores it.
	restart()
	transfer("10.77.0.2")
	publicBefore := run("exec", bridge, "wg", "show", "wg0", "public-key")
	// Rotate uplink keys/address, keeping the LAN identity and router configuration.
	next := awg.NewKeys()
	write("awg0.conf", settings.Server([]awg.Peer{{Public: next.Public, PSK: next.PSK, Address: "10.66.0.3"}}))
	run("exec", server, "awg", "syncconf", "awg0", "/config/awg0.conf")
	write("uplink.conf", settings.Client(next, "10.66.0.3", ip(server), 51820, awg.DefaultSignature()))
	restart()
	if publicBefore != run("exec", bridge, "wg", "show", "wg0", "public-key") {
		t.Fatal("LAN identity changed on uplink rotation")
	}
	transfer("10.77.0.2")
	transfer("192.168.55.9")

	for _, test := range []struct{ transport, name, domain, profile string }{
		{"xhttp", xhttp, "gateway-site.example.org", xhttpProfile},
		{"reality", reality, "gateway-reality.example.org", realityProfile},
	} {
		run("run", "-d", "--network", prefix, "--network-alias", test.domain, "--name", test.name,
			"--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--read-only", "-v", dir+":/config:ro",
			"--entrypoint", "xray", image, "run", "-c", "/config/"+test.transport+".json")
		write("uplink.conf", test.profile)
		// The production preflight runs an ephemeral gateway without a
		// published ingress. In offline runs use private fixture addresses.
		probe := append([]string{"run", "--rm"}, base[2:]...)
		probe = append(probe, "--env", "SSL_CERT_FILE=/config/trusted.pem",
			"--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv4.conf.all.rp_filter=0",
			"--sysctl", "net.ipv4.conf.default.rp_filter=0", "--sysctl", "net.ipv6.conf.all.disable_ipv6=1",
			"-v", dir+":/config:ro")
		if os.Getenv("AWG_TEST_EGRESS") != "true" {
			write("offline-probe", `#!/bin/sh
set -eu
[ "$(dig -b 198.18.0.1 @`+target+` -p 9053 fixture.example A +short +time=2 +tries=1 +noedns)" = 192.0.2.3 ]
curl --interface 198.18.0.1 --silent --fail --max-time 3 http://`+target+`:9090/payload >/dev/null
`)
			if err := os.Chmod(filepath.Join(dir, "offline-probe"), 0755); err != nil {
				t.Fatal(err)
			}
			probe = append(probe, "-v", dir+"/offline-probe:/usr/local/bin/cuchi-gateway-healthcheck:ro")
		}
		run(append(probe, image, "probe")...)
		restart()
		if publicBefore != run("exec", bridge, "wg", "show", "wg0", "public-key") {
			t.Fatal("LAN identity changed on switch to Xray")
		}
		transfer("10.77.0.2")
		transfer("192.168.55.9")
		checkEgress()
		t.Logf("WG -> Xray/%s traffic passed with stable LAN identity", test.transport)
	}
	run("stop", reality)
	deny()
	run("exec", bridge, "ip", "link", "set", "xray0", "down")
	deny()
	t.Log("Fail-closed passed with absent Xray server and down TUN")
	write("uplink.conf", settings.Client(next, "10.66.0.3", ip(server), 51820, awg.DefaultSignature()))
	restart()
	transfer("10.77.0.2")
}
