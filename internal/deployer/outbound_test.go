package deployer

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
)

func outboundFixture() OutboundPayload {
	return OutboundPayload{
		ServerID: cryptobox.ID(), Image: "ghcr.io/netherquartz/cu-chi-awg@sha256:" + strings.Repeat("a", 64),
		PrivateKey: awg.NewKeys().Private, PublicIP: "192.0.2.45", Generation: 1,
		Peers: []OutboundPeer{{awg.NewKeys().Public, "172.30.0.2/32"}, {awg.NewKeys().Public, "172.30.0.3/32"}},
	}
}

func TestOutboundPayload(t *testing.T) {
	if out, err := exec.Command("bash", "-n", "-c", outboundApply).CombinedOutput(); err != nil {
		t.Fatalf("installer syntax: %v %s", err, out)
	}
	p := outboundFixture()
	conf, err := p.config()
	if err != nil || bytes.Count(conf, []byte("[Peer]")) != 2 || !bytes.Contains(conf, []byte("ListenPort = 51820\n")) {
		t.Fatal("valid exit configuration rejected")
	}
	p.Peers[0], p.Peers[1] = p.Peers[1], p.Peers[0]
	if permuted, err := p.config(); err != nil || !bytes.Equal(conf, permuted) {
		t.Fatal("order affected snapshot")
	}
	for i, mutate := range []func(*OutboundPayload){
		func(p *OutboundPayload) { p.Generation = 0 },
		func(p *OutboundPayload) { p.Image += ":latest" },
		func(p *OutboundPayload) { p.ServerID = "bad" },
		func(p *OutboundPayload) { p.PublicIP = "127.0.0.1" },
		func(p *OutboundPayload) { p.PublicIP = "example.org" },
		func(p *OutboundPayload) { p.PrivateKey += "\nPostUp = bad" },
		func(p *OutboundPayload) { p.PrivateKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		func(p *OutboundPayload) {
			p.Peers[0].PublicKey = base64.StdEncoding.EncodeToString(append([]byte{1}, make([]byte, 31)...))
		},
		func(p *OutboundPayload) { p.Peers[0].PublicKey = p.Peers[1].PublicKey },
		func(p *OutboundPayload) { p.Peers[0].Address = p.Peers[1].Address },
		func(p *OutboundPayload) { p.Peers[0].Address = "172.30.0.1/32" },
		func(p *OutboundPayload) { p.Peers[0].Address = "172.30.255.255/32" },
		func(p *OutboundPayload) { p.Peers[0].Address = "172.30.1.1/24" },
		func(p *OutboundPayload) { p.Peers[0].Address = "172.31.0.2/32" },
		func(p *OutboundPayload) { p.Peers[0].Address = "172.30.0.2/32\nEndpoint = malicious" },
		func(p *OutboundPayload) {
			k := awg.NewKeys()
			p.PrivateKey = k.Private
			p.Peers[0].PublicKey = k.Public
		},
	} {
		p := outboundFixture()
		mutate(&p)
		if out, err := p.config(); err == nil || out != nil || err.Error() != "outbound_configuration_invalid" {
			t.Errorf("invalid case %d accepted or leaked material", i)
		}
	}
}

// Exercise the installer against an isolated Docker network. Replace only
// host prerequisites, published port and Internet identity checks. No traffic
// can reach the public Internet. The listener, NAT and ACLs are the real ones.
func TestOutboundPackets(t *testing.T) {
	image := os.Getenv("WARP_TEST_IMAGE")
	if image == "" {
		t.Skip("requires a local AWG runtime image")
	}
	p := outboundFixture()
	clientKey := awg.NewKeys()
	p.Peers[0].PublicKey = clientKey.Public
	peers := p.Peers
	name := "exit-test-" + p.ServerID
	client, target := name+"-client", name+"-target"
	root := warpFixtureDir(t)
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
			if len(logs) > 0 {
				t.Logf("exit logs: %.300s", logs)
			}
		}
		exec.Command("docker", "rm", "-f", name, name+"-previous", target, client).Run()
		exec.Command("docker", "network", "rm", name).Run()
	})
	docker := func(args ...string) string {
		t.Helper()
		return reconnectDocker(t, args...)
	}
	// The production container reads root-owned mode 0600 files. A non-root
	// test runner's UID differs from the UID seen by container root.
	fixture := strings.NewReplacer(
		"/opt/cu-chi/$id/outbound", root,
		"/run/lock/cuchi-outbound.lock", "/dev/null",
		"name=cuchi-outbound", "name="+name,
		"network create --label", "network create --internal --label",
		"--subnet=172.29.111.0/24", "--subnet=198.51.100.0/28",
		"-p 0.0.0.0:51820:51820/udp", "",
		"--cap-add NET_ADMIN", "--cap-add NET_ADMIN --cap-add DAC_OVERRIDE",
		"get() { curl", "get() { echo ip=192.0.2.45; return; curl",
	).Replace(outboundApply)
	fixture = "apt-get(){ return 1; }\nflock(){ :; }\nmodprobe(){ :; }\nsystemctl(){ :; }\nip(){ echo '1: dev inet 192.0.2.45/32'; }\n" + fixture
	if runtime.GOOS == "darwin" {
		fixture = strings.ReplaceAll(fixture, "mv -Tf", "mv -fh")
	}
	apply := func(script, expect string) {
		t.Helper()
		conf, err := p.config()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "bash", "-c", script, "--", p.ServerID, image, p.PublicIP, strconv.FormatInt(p.Generation, 10), strconv.Itoa(len(conf)))
		cmd.Stdin = bytes.NewReader(conf)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if (err == nil) != (expect == "CUCHI_OUTBOUND_OK") || strings.TrimSpace(string(out)) != expect {
			t.Fatalf("apply generation %d: %v stdout %.100s stderr %.400s", p.Generation, err, out, stderr.String())
		}
	}
	const ok = "CUCHI_OUTBOUND_OK"
	p.Peers = nil
	apply(strings.Replace(fixture, "size=$5", "size=$(( $5 + 1 ))", 1), "CUCHI_ERROR_outbound_configuration_invalid")
	apply(fixture, ok)
	before := docker("inspect", "-f", "{{.Id}} {{.State.StartedAt}}", name)
	p.Generation++
	p.Peers = peers[:1]
	if err := os.Symlink("current", filepath.Join(root, "current.new")); err != nil {
		t.Fatal(err)
	}
	apply(fixture, ok)
	apply(fixture, ok)
	public := docker("exec", name, "wg", "show", "wg0", "public-key")
	ip := func(container string) string {
		return docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
	}
	exitIP := ip(name)
	// Give the synthetic destination public-like and private addresses.
	run := func(container, addr, script string) {
		t.Helper()
		docker("run", "-d", "--name", container, "--network", name, "--ip", addr, "--cap-drop=ALL", "--cap-add=NET_ADMIN", "--read-only", "--tmpfs", "/tmp", "--entrypoint", "sh", image, "-ec", script)
		for range 50 {
			if exec.CommandContext(t.Context(), "docker", "exec", container, "test", "-e", "/tmp/ready").Run() == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("fixture %s not ready", container)
	}
	run(target, "198.51.100.10", `ip addr add 192.0.2.45/32 dev lo
ip addr add 10.77.0.1/32 dev lo
ip addr add 169.254.169.254/32 dev lo
echo allowed >/tmp/result
touch /tmp/ready
exec httpd -f -p 9090 -h /tmp`)
	for _, dest := range []string{"192.0.2.45", "10.77.0.1", "169.254.169.254"} {
		docker("exec", name, "ip", "route", "add", dest+"/32", "via", ip(target))
	}
	run(client, "198.51.100.11", `ip link add wg0 type wireguard
ip addr add 172.30.0.2/32 dev wg0
ip link set wg0 mtu 1280 up
for dest in 198.51.100.10 192.0.2.45 10.77.0.1 169.254.169.254 172.30.0.1; do ip route add "$dest/32" dev wg0; done
touch /tmp/ready
exec tail -f /dev/null`)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\n[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = 0.0.0.0/0\n", clientKey.Private, public, exitIP)
	cmd := exec.CommandContext(t.Context(), "docker", "exec", "-i", client, "wg", "setconf", "wg0", "/dev/stdin")
	cmd.Stdin = strings.NewReader(conf)
	if err := cmd.Run(); err != nil {
		t.Fatal("client config failed", err)
	}
	request := func(addr string, want bool) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "docker", "exec", client, "curl", "-qfs", "--max-time", "2", "http://"+addr+":9090/result").Output()
		if (err == nil) != want || want && string(out) != "allowed\n" {
			t.Fatalf("destination %s: expected allowed=%t, err=%v", addr, want, err)
		}
	}
	request("198.51.100.10", true)
	since := docker("exec", name, "wg", "show", "wg0", "latest-handshakes")
	p.Peers = peers
	p.Generation++
	apply(fixture, ok)
	if before != docker("inspect", "-f", "{{.Id}} {{.State.StartedAt}}", name) || !strings.Contains(docker("exec", name, "wg", "show", "wg0", "latest-handshakes"), since) {
		t.Fatal("unaffected peer or container restarted")
	}
	// Same-generation snapshot changes and older snapshots must be fenced.
	p.Peers = peers[:1]
	apply(fixture, "CUCHI_ERROR_stale_generation")
	p.Generation--
	apply(fixture, "CUCHI_ERROR_stale_generation")
	p.Generation += 2
	// A failure after kernel sync must restore both original peers.
	broken := strings.Replace(fixture, "cmp -s ", "false && cmp -s ", 1)
	apply(broken, "CUCHI_ERROR_runtime_start_failed")
	if len(strings.Fields(docker("exec", name, "wg", "show", "wg0", "peers"))) != 2 {
		t.Fatal("failed sync did not restore old peers")
	}
	request("198.51.100.10", true)
	for _, dest := range []string{"192.0.2.45", "10.77.0.1", "169.254.169.254"} {
		request(dest, false)
	}
	drops := docker("exec", name, "iptables", "-nvxL", "FORWARD")
	for _, block := range []string{"192.0.2.45", "10.0.0.0/8", "169.254.0.0/16"} {
		hit := false
		for _, line := range strings.Split(drops, "\n") {
			if strings.Contains(line, "DROP") && strings.Contains(line, block) && strings.Fields(line)[0] != "0" {
				hit = true
			}
		}
		if !hit {
			t.Fatalf("no firewall drop observed for %s", block)
		}
	}
	apply(fixture, ok)
	docker("restart", "-t", "1", name)
	for range 30 {
		if exec.Command("docker", "exec", name, "test", "-e", "/run/cuchi-ready").Run() == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if docker("exec", name, "wg", "show", "wg0", "peers") != clientKey.Public {
		t.Fatal("peer state was not persisted")
	}
	if conf, err := os.ReadFile(filepath.Join(root, "current", "wg0.conf")); err != nil || !bytes.Contains(conf, []byte(clientKey.Public)) {
		t.Fatal("committed file missing peer")
	}
	p.Generation++
	p.Peers = nil
	offline := strings.Replace(fixture, "echo ip=192.0.2.45; return;", "return 1;", 1)
	apply(offline, ok)
	apply(offline, ok)
	if docker("exec", name, "wg", "show", "wg0", "peers") != "" {
		t.Fatal("last peer still present")
	}
	p.Generation++
	p.Peers = peers
	apply(offline, "CUCHI_ERROR_outbound_ip_mismatch")
	if docker("exec", name, "wg", "show", "wg0", "peers") != "" {
		t.Fatal("peer added to unverified exit")
	}
}
