package deployer

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

func TestManagedProbeInputs(t *testing.T) {
	id := cryptobox.ID()
	c := Credentials{Host: "203.0.113.1"}
	for _, invalid := range []string{"127.0.0.1", "172.30.0.4", "::1", "", c.Host, "host.example", "192.0.2.3;exit 1"} {
		if got := (SSH{}).ProbeAWGDetails(t.Context(), c, id, 2, awg.NewSettings(), "outbound:"+invalid); got.Result != "configuration" {
			t.Error("AWG probe accepted invalid exit")
		}
		if got := (SSH{}).ProbeXrayOutboundDetails(t.Context(), c, id, 2, "", invalid); got.Result != "configuration" {
			t.Error("Xray probe accepted invalid exit")
		}
	}
}

// Exercise the actual bound checks. No request may leave the AWG interface
// or Xray client. A reachable Internet through a different exit is a failure.
func TestManagedProbeObservedAddress(t *testing.T) {
	shared, err := os.ReadFile("../../deploy/awg/uplink-check.sh")
	if err != nil {
		t.Fatal(err)
	}
	const responses = `
set -eu
egress=outbound:203.0.113.7
traceValue=$1
aws=$2
dns=$3
reply() {
 case "$1" in
  https://1.1.1.1/cdn-cgi/trace|https://1.0.0.1/cdn-cgi/trace)
   [ "$traceValue" != down ] || return 28
   printf 'ip=%s\nwarp=off\n' "$traceValue" ;;
  https://checkip.amazonaws.com/)
   [ "$dns" = up ] || return 6
   [ "$aws" != down ] || return 28
   printf '%s\n' "$aws" ;;
  https://example.org/) [ "$dns" = up ] || return 6 ;;
  *) return 1 ;;
 esac
}
`
	awgCheck := responses + string(shared) + `
dig() {
 [ "$dns" = up ] || return 1
 case "$*" in *"-b 10.66.255.254 @"*) printf '192.0.2.88\n';; *) return 1;; esac
}
curl() {
 case "$*" in *"--interface 10.66.255.254 "*) ;; *)return 1;; esac
 for url do :; done
 if [ "$url" = https://checkip.amazonaws.com/ ]; then
  case "$*" in *"--resolve checkip.amazonaws.com:443:192.0.2.88 "*) ;; *)return 1;; esac
 fi
 reply "$url" || return $?
 printf '\n200'
}
uplink_dns 10.66.255.254
uplink_https 10.66.255.254 "$egress"
`
	xrayCheck := responses + xrayEgress + `
pid=812
nsenter() {
 case "$*" in *"-n -t 812 curl -q --noproxy  --socks5-hostname 127.0.0.1:1080 "*) ;; *)return 1;; esac
 reply "${!#}"
}
check_egress
`
	const ip = "203.0.113.7"
	for name, script := range map[string]string{"awg": awgCheck, "xray": xrayCheck} {
		for _, tt := range []struct {
			trace, aws, dns string
			ok              bool
		}{
			{ip, ip, "up", true}, {"down", ip, "up", true}, {ip, "down", "up", true},
			{"down", "down", "up", false}, {ip, "203.0.113.70", "up", false}, {"203.0.113.70", "down", "up", false},
			{ip, ip, "down", false}, {"", "", "up", false},
		} {
			shell := "bash"
			if name == "awg" {
				shell = "sh"
			}
			out, err := exec.Command(shell, "-c", script, "--", tt.trace, tt.aws, tt.dns).CombinedOutput()
			if (err == nil) != tt.ok || len(out) != 0 {
				t.Errorf("%s %+v unexpected result: %v, %q", name, tt, err, out)
			}
		}
	}
}

func TestManagedProbeUsesOnlyTechnicalIdentity(t *testing.T) {
	k := xray.Generate()
	key, peer := awg.NewKeys(), awg.NewKeys()
	profile, err := egress.NewOutbound(key.Private, peer.Public, "192.0.2.9", "172.30.0.8/32")
	if err != nil {
		t.Fatal(err)
	}
	device, probe := cryptobox.ID(), cryptobox.ID()
	const site = "node.example"
	_, body, ok := strings.Cut(xhttpHealth, "config=$(python3 ")
	body, _, found := strings.Cut(body, "\n# Feed the client")
	if !ok || !found {
		t.Fatal("missing probe builder")
	}
	script := `file=$1 domain=$2 template=$3 egress=$4
finish(){ exit 1; }
config=$(python3 ` + body + `
printf '%s' "$config"
`
	for _, domain := range []string{"", site} {
		var server, client, template []byte
		if domain == "" {
			server, client, err = xray.RealityOutboundConfigs(k, site, probe, []string{device}, profile)
			if err != nil {
				t.Fatal(err)
			}
			_, template, err = xray.Configs(xray.Identity{}, "", "", nil)
		} else {
			server, client, err = xray.XHTTPWarpConfigs(site, k.Short, probe, []string{device}, profile)
			if err != nil {
				t.Fatal(err)
			}
			_, template, err = xray.XHTTPConfigs(site, "0000000000000000", "", nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "server.json")
		if err = os.WriteFile(path, server, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "public-key"), []byte(k.Public+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		build := func(ip string) ([]byte, error) {
			return exec.Command("bash", "-c", script, "--", path, domain, string(template), "outbound:"+ip).Output()
		}
		if _, err := build("192.0.2.10"); err == nil {
			t.Fatal("wrong endpoint accepted")
		}
		raw, err := build(profile.OutboundIP)
		if err != nil {
			t.Fatal("valid probe rejected", err)
		}
		for _, secret := range []string{device, key.Private, k.Private, profile.OutboundIP} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatal("client retained server-only data")
			}
		}
		var expected, actual map[string]any
		if json.Unmarshal(client, &expected) != nil || json.Unmarshal(raw, &actual) != nil ||
			!reflect.DeepEqual(expected["outbounds"], actual["outbounds"]) {
			t.Fatal("periodic check differs from initial technical identity")
		}
	}
}
