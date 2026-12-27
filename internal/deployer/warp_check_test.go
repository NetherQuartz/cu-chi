package deployer

import (
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestWarpEvidence(t *testing.T) {
	for _, input := range []string{
		"",
		"google=1\ntrace=off\napple=1",
		"trace=192.0.2.1\napple=1\ngoogle=1\ngoogle=0",
		"trace=127.0.0.1\naws=-\napple=1\ngoogle=1",
		"trace=192.0.2.1\naws=10.1.1.1\napple=1\ngoogle=1",
		"trace=192.0.2.1\naws=203.0.113.1\napple=x\ngoogle=1",
		"trace=192.0.2.1\naws=203.0.113.1\napple=0\ngoogle=1\nextra",
	} {
		if got := warpEvidence(input); !reflect.DeepEqual(got, WarpCheck{Result: "management"}) {
			t.Fatal("accepted malformed probe output")
		}
	}
}

// Use the same HTTPS fixtures for the real embedded AWG and XHTTP scripts.
// Both adapters must take the tunnel route, even when DNS is unavailable.
func TestWarpProbeControls(t *testing.T) {
	_, data, found := strings.Cut(xhttpHealth, "warp_fetch() {")
	fetch, _, ok := strings.Cut(data, "# A failed or killed")
	if !found || !ok {
		t.Fatal("missing XHTTP checks")
	}
	const controls = `
trace=$1
aws=$2
apple=$3
google=$4
dns=$5
fetch_mock() {
    case "$dns" in
      probe-fault) return 1;;
      missing-tool) return 127;;
      interface-fault) return 45;;
      offline) return 7;;
      aws-fault) if [ "$1" = https://checkip.amazonaws.com/ ]; then return 77; fi;;
    esac
    case "$1" in
      https://1.1.1.1/cdn-cgi/trace) printf '%s' "$trace";;
      https://checkip.amazonaws.com/) printf '%s' "$aws";;
      https://www.apple.com/library/test/success.html) printf '%s' "$apple";;
      https://connectivitycheck.gstatic.com/generate_204) printf '%s' "$google";;
      *) return 1;;
    esac
}
`
	xhttp := controls + `
set -euo pipefail
pid=123
nsenter() {
    case "$*" in *"--noproxy  --socks5-hostname 127.0.0.1:1080"*) ;; *) return 1;; esac
    for last; do :; done
    fetch_mock "$last"
}
warp_fetch() {` + fetch + "printf '%s\\n' \"$report\""
	awg := controls + `
amneziawg-go(){ exec sleep 30; }
awg(){ [ "$*" = "setconf probe0 /config/probe.conf" ]; }
sleep(){ :; }
iptables(){ printf '%s\n' "$*" >>"$rules"; }
ip(){ printf '%s\n' "$*" >>"$rules"; }
dig() {
    case "$dns" in down) return 9;; dig-fault) return 10;; esac
    case "$*" in "-4 -b 10.66.255.254 @1.1.1.1 "*) printf 'alias.test.\n192.0.2.8\n';; *) return 1;; esac
}
curl() {
    grep -Fxq -- '-P OUTPUT DROP' "$rules" &&
    grep -Fxq -- '-A OUTPUT -o probe0 -j ACCEPT' "$rules" &&
    grep -Fxq -- 'route replace default dev probe0' "$rules" || return 1
    for last; do :; done
    site=${last#https://}
    host=${site%%/*}
    address=192.0.2.8
    if [ "$host" = 1.1.1.1 ]; then address=1.1.1.1; fi
    case "$*" in *"--interface probe0 --resolve $host:443:$address "*)fetch_mock "$last";; *)return 1;; esac
}
rules=$6
` + strings.Replace(warpAWGScript(), "/tmp/probe.log", "/dev/null", 1)
	const trace = "warp=on\nip=192.0.2.14\nua=private\n\n200"
	const aws = "198.51.100.11\n\n200"
	const apple = "<HTML><BODY>Success</BODY></HTML>\n200"
	const google = "\n204"
	for _, adapter := range []struct{ name, script string }{{"awg", awg}, {"xhttp", xhttp}} {
		t.Run(adapter.name, func(t *testing.T) {
			for _, tc := range []struct {
				trace, aws, apple, google, dns, result, ip string
				controls                                   string
			}{
				{trace, aws, apple, google, "up", "ok", "198.51.100.11", "google apple aws"},
				{"warp=plus\nip=192.0.2.14\n200", "", apple, google, "up", "ok", "", "google apple"},
				{trace, aws, "503", "error\n204", "up", "partial", "198.51.100.11", "aws"},
				{trace, "private\n200", "other\n200", "\n200", "up", "partial", "", ""},
				{trace, aws, apple, google, "down", "partial", "", ""},
				{trace, aws, apple, google, "offline", "data", "", ""},
				{"warp=off\nip=192.0.2.14\n200", aws, apple, google, "up", "off", "", "google apple aws"},
				{"warp=off\nip=192.0.2.14\n200", "", apple, "", "up", "off", "", "apple"},
				{"", aws, apple, google, "up", "data", "198.51.100.11", "google apple aws"},
				{"warp=on\nip=192.0.2.14\n302", "", "", "", "up", "data", "", ""},
				{"warp=on\nwarp=off\nip=192.0.2.14\n200", aws, apple, google, "up", "data", "198.51.100.11", "google apple aws"},
			} {
				if adapter.name == "xhttp" && tc.dns == "down" {
					continue
				}
				cmd := exec.Command("bash", "-c", adapter.script, "--", tc.trace, tc.aws, tc.apple, tc.google, tc.dns, t.TempDir()+"/rules")
				out, err := cmd.CombinedOutput()
				w := warpEvidence(string(out))
				if err != nil || strings.Contains(string(out), "private") || w.Result != tc.result || w.Tested != 3 || w.Controls == nil || w.Passed != len(w.Controls) || strings.Join(w.Controls, " ") != tc.controls || w.ExternalIP != tc.ip {
					t.Fatalf("want %s with %q passing, got %+v (%v)", tc.result, tc.controls, w, err)
				}
				if (w.Result == "ok" || w.Result == "partial") != (w.TraceIP == "192.0.2.14") {
					t.Fatal("unexpected WARP address")
				}
			}
			for _, fault := range []string{"probe-fault", "interface-fault", "missing-tool", "aws-fault", "dig-fault"} {
				if adapter.name == "xhttp" && fault == "dig-fault" {
					continue
				}
				cmd := exec.Command("bash", "-c", adapter.script, "--", trace, aws, apple, google, fault, t.TempDir()+"/rules")
				out, err := cmd.Output()
				if w := warpEvidence(string(out)); err == nil || !reflect.DeepEqual(w, WarpCheck{Result: "management"}) {
					t.Fatalf("%s produced probe evidence %+v (%v)", fault, w, err)
				}
			}
		})
	}
}
