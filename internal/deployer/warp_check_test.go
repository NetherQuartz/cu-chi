package deployer

import (
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestWarpEvidence(t *testing.T) {
	const sample = "trace=192.0.2.1\ntrace_alt=timeout\nnumeric=ok\napple=ok\ngoogle=ok\naws=203.0.113.1\n1.1.1.1=timeout\n1.0.0.1=ok\n8.8.8.8=ok\n"
	for _, input := range []string{
		"",
		"google=1\ntrace=off\napple=1",
		sample + "trace=off",
		sample + "tx_bytes=1\ntx_bytes=2",
		sample + "rx_dropped=-1",
		sample + "rx_bytes=18446744073709551616",
		sample + "dns=ok",
		strings.Replace(sample, "8.8.8.8=ok\n", "", 1),
		strings.Replace(sample, "numeric=ok", "numeric=off", 1),
		strings.Replace(sample, "numeric=ok", "numeric=http_2xy", 1),
		strings.Replace(sample, "8.8.8.8=ok", "8.8.8.8=private", 1),
		strings.Replace(sample, "192.0.2.1", "127.0.0.1", 1),
		strings.Replace(sample, "203.0.113.1", "10.1.1.1", 1),
		strings.Repeat("x", warpReportLimit+1),
	} {
		if got := warpEvidence(input); !reflect.DeepEqual(got, WarpCheck{Result: "management"}) {
			t.Fatal("accepted malformed probe output")
		}
	}
	if got := warpEvidence(strings.Replace(sample, "trace_alt=timeout", "trace_alt=off", 1)); got.Result != "off" || got.TraceIP != "" || got.ExternalIP != "" || got.Cause() != "off" {
		t.Fatal("explicit direct exit must override a healthy parallel trace")
	}
}

func TestWarpMetrics(t *testing.T) {
	// Mock /proc and wg locally. Only numeric counters may reach the NAS.
	metrics := strings.Replace(warpMetrics, "/proc/$runtime_pid/net", "$root/net", 1)
	script := `set -eu
root=$1
mkdir "$root/net"
echo 'Udp: InDatagrams InErrors RcvbufErrors
Udp: 100 8 3' >"$root/net/snmp"
echo 'eth0: 160 1 0 2 0 0 0 0 240 8 0 4 0 0 0 0' >"$root/net/dev"
date(){ echo 900; }
timeout(){
 case "$*" in
   *inspect*) echo 321 ;;
   *latest-handshakes*) echo 'private 873' ;;
   *transfer*) echo 'private 40 56' ;;
   *) exit 1 ;;
 esac
}
` + metrics + `
warp_metrics fixture "$2"`
	for _, protocol := range []string{"awg", "xhttp"} {
		out, err := exec.Command("bash", "-c", script, "--", t.TempDir(), protocol).CombinedOutput()
		want := "udp_in_errors=8\nudp_buffer_errors=3\nrx_dropped=2\ntx_dropped=4\n"
		if protocol == "awg" {
			want += "handshake_age_seconds=27\nrx_bytes=40\ntx_bytes=56\n"
		} else {
			want += "rx_bytes=160\ntx_bytes=240\n"
		}
		if err != nil || string(out) != want {
			t.Fatalf("metrics %s: %v, %q", protocol, err, out)
		}
	}
}

// Use the same HTTPS fixtures for the real embedded AWG and XHTTP scripts.
// Both adapters must take the tunnel route, even when DNS is unavailable.
func TestWarpProbeControls(t *testing.T) {
	_, data, found := strings.Cut(xhttpHealth, "warp_dns() {")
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
      offline) return 28;;
      primary) case "$1" in https://1.1.1.1/*) return 28;; esac;;
      rejected) case "$1" in https://1.1.1.1/*|https://1.0.0.1/*|https://8.8.8.8/*) ;; *) printf 'private\n429'; return 0;; esac;;
      down) case "$1" in https://1.1.1.1/*|https://1.0.0.1/*|https://8.8.8.8/*) ;; *) return 6;; esac;;
      aws-fault) if [ "$1" = https://checkip.amazonaws.com/ ]; then return 77; fi;;
    esac
    case "$1" in
      https://8.8.8.8/*) printf 'private\n200';;
      https://1.1.1.1/cdn-cgi/trace|https://1.0.0.1/cdn-cgi/trace) printf '%s' "$trace";;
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
    if [ "$4" = python3 ]; then
        for ip in 1.1.1.1 1.0.0.1 8.8.8.8; do
            case "$dns/$ip" in offline/*|down/*|primary/1.1.1.1) r=timeout;; *) r=ok;; esac
            printf '%s=%s\n' "$ip" "$r"
        done
        return 0
    fi
    case "$*" in *"--noproxy  --socks5-hostname 127.0.0.1:1080"*) ;; *) return 1;; esac
    for last; do :; done
    fetch_mock "$last"
}
warp_dns() {` + fetch + "printf '%s\\n' \"$report\""
	awg := controls + `
amneziawg-go(){ exec sleep 30; }
awg(){ [ "$*" = "setconf probe0 /config/probe.conf" ]; }
sleep(){ :; }
iptables(){ printf '%s\n' "$*" >>"$rules"; }
ip(){ printf '%s\n' "$*" >>"$rules"; }
dig() {
    case "$dns/$4" in down/*|offline/*|primary/@1.1.1.1) return 9;; dig-fault/*) return 10;; esac
    case "$*" in "-4 -b 10.66.255.254 @1.1.1.1 "*|"-4 -b 10.66.255.254 @1.0.0.1 "*|"-4 -b 10.66.255.254 @8.8.8.8 "*) printf 'alias.test.\n192.0.2.8\n';; *) return 1;; esac
}
curl() {
    grep -Fxq -- '-P OUTPUT DROP' "$rules" &&
    grep -Fxq -- '-A OUTPUT -o probe0 -j ACCEPT' "$rules" &&
    grep -Fxq -- 'route replace default dev probe0' "$rules" || return 1
    for last; do :; done
    site=${last#https://}
    host=${site%%/*}
    address=192.0.2.8
    case "$host" in 1.1.1.1|1.0.0.1|8.8.8.8) address=$host;; esac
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
				{trace, aws, apple, google, "primary", "ok", "198.51.100.11", "google apple aws"},
				{trace, aws, apple, google, "rejected", "partial", "", ""},
				{trace, aws, apple, google, "down", "partial", "", ""},
				{trace, aws, apple, google, "offline", "data", "", ""},
				{"warp=off\nip=192.0.2.14\n200", aws, apple, google, "up", "off", "", "google apple aws"},
				{"warp=off\nip=192.0.2.14\n200", "", apple, "", "up", "off", "", "apple"},
				{"", aws, apple, google, "up", "data", "198.51.100.11", "google apple aws"},
				{"warp=on\nip=192.0.2.14\n302", "", "", "", "up", "data", "", ""},
				{"warp=on\nwarp=off\nip=192.0.2.14\n200", aws, apple, google, "up", "data", "198.51.100.11", "google apple aws"},
			} {
				cmd := exec.Command("bash", "-c", adapter.script, "--", tc.trace, tc.aws, tc.apple, tc.google, tc.dns, t.TempDir()+"/rules")
				out, err := cmd.CombinedOutput()
				w := warpEvidence(string(out))
				if err != nil || strings.Contains(string(out), "private") || w.Result != tc.result || w.Tested != 3 || w.Controls == nil || w.Passed != len(w.Controls) || strings.Join(w.Controls, " ") != tc.controls || w.ExternalIP != tc.ip {
					t.Fatalf("want %s with %q passing, got %+v (%v)", tc.result, tc.controls, w, err)
				}
				causes := map[string]string{"down": "dns", "offline": "transport", "primary": "healthy", "rejected": "services"}
				if cause := causes[tc.dns]; cause != "" && w.Diagnostics.Cause != cause {
					t.Fatalf("want %s got %+v", cause, w.Diagnostics)
				}
				if tc.dns == "rejected" && w.Diagnostics.HTTPS["aws"] != "http_429" {
					t.Fatal(w.Diagnostics)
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
