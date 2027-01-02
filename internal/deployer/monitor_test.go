package deployer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/xray"
)

func TestMonitoringParserRejectsTruncatedAndSensitiveOutput(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	at := time.Unix(10000, 0)
	base := "BOOT test\nCPU 100 20\nCORES 2\nMEM 1000 400\nDISK 1000 500\nUPTIME 100\nNET eth0 1000 2000\nTUNNEL 1\nEPOCH start\nPEER " + key + " 5 8\nHANDSHAKE " + key + " 9999\nXRAY 1\nSITE 0\nEND\n"
	s, err := parseObservation(base, at)
	if err != nil || !s.Tunnel || s.Xray == nil || !*s.Xray || s.Site == nil || *s.Site || len(s.Peers) != 1 || s.Peers[0].RX != 5 {
		t.Fatal("valid response rejected", err)
	}
	for _, bad := range []string{strings.TrimSuffix(base, "END\n"), base + "PRIVATEKEY secret\n", strings.Replace(base, "MEM 1000 400", "MEM 1000 -4", 1), strings.Replace(base, "9999", "99999999", 1), strings.Replace(base, "UPTIME 100", "UPTIME NaN", 1), strings.Replace(base, "TUNNEL 1", "TUNNEL 0", 1), base + "BOOT duplicate\n", strings.Replace(base, "XRAY 1", "XRAY unknown", 1), base + "SITE 1\n"} {
		if _, err := parseObservation(bad, at); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
}

const monitorHost = "BOOT test\nCPU 100 20\nCORES 2\nMEM 1000 400\nDISK 1000 500\nUPTIME 100\nNET eth0 1000 2000\nTUNNEL 0\n"
const xrayEpoch = "2026-01-02T03:04:05.123456789Z"

func TestMonitorOutboundListener(t *testing.T) {
	// Execute only the listener check with a fake committed release and CLI.
	_, tail, ok := strings.Cut(monitorScript, "\nif [[ -s /opt/cu-chi/$1/outbound/current/wg0.conf ]]; then\n")
	block, _, end := strings.Cut(tail, "\nfi\n")
	if !ok || !end {
		t.Fatal("missing outbound check")
	}
	marker := t.TempDir() + "/wg0.conf"
	if err := os.WriteFile(marker, []byte("marker"), 0600); err != nil {
		t.Fatal(err)
	}
	const mock = `set -euo pipefail
exec 3>&2
mode=$2
cid=$(printf '%064d' 1)
timeout() { shift 3; "$@"; }
docker(){
 if [[ $1 == inspect ]]; then
  echo inspect >&3
  [[ $3 == *io.cuchi.outbound* && $4 == cuchi-outbound ]] || return 1
  case $mode in
   missing) return 1 ;;
   foreign) echo "$cid true stranger" ;;
   stopped) echo "$cid false owner" ;;
   *) echo "$cid true owner" ;;
  esac
 else
  echo exec >&3
  [[ "$*" == "exec $cid wg show wg0 listen-port" ]] || return 1
  case $mode in
   failure) echo 51820; return 1 ;;
   port) echo 51821 ;;
   *) echo 51820 ;;
  esac
 fi
}
if [[ -s "$3" ]]; then
`
	for _, mode := range []string{"no-marker", "missing", "foreign", "stopped", "failure", "port", "ready"} {
		t.Run(mode, func(t *testing.T) {
			var executed strings.Builder
			file := marker
			if mode == "no-marker" {
				file += ".missing"
			}
			cmd := exec.Command("bash", "-c", mock+block+"\nfi\n", "--", "owner", mode, file)
			cmd.Stderr = &executed
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			want := "inspect\n"
			switch mode {
			case "no-marker":
				want = ""
			case "failure", "port", "ready":
				want += "exec\n"
			}
			if executed.String() != want {
				t.Fatal("unexpected Docker commands", executed.String())
			}
			s, err := parseObservation(monitorHost+string(out)+"END\n", time.Now())
			if err != nil || (s.OutboundListener == nil) != (mode == "no-marker") ||
				s.OutboundListener != nil && *s.OutboundListener != (mode == "ready") {
				t.Fatal("unexpected exit telemetry", err)
			}
		})
	}
	for _, invalid := range []string{"OUTBOUND 2\n", "OUTBOUND 1\nOUTBOUND 0\n", "OUTBOUND 1 other\n"} {
		if _, err := parseObservation(monitorHost+invalid+"END\n", time.Now()); err == nil {
			t.Fatal("invalid exit report accepted")
		}
	}
}

func TestOptionalXrayCounters(t *testing.T) {
	const base = monitorHost + "XRAY 1\nSITE 1\nEND\n"
	const header = "XRAY_STATS " + xrayEpoch + "\n"
	const label = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const output = `{"stat":[
	 {"name":"user>>>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa>>>traffic>>>downlink","value":80},
	 {"name":"user>>>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA>>>traffic>>>uplink","value":6},
	 {"name":"user>>>wrong>>>traffic>>>uplink","value":22},
	 {"name":"user>>>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb>>>traffic>>>uplink"},
	 {"name":"user>>>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb>>>traffic>>>other","value":5},
	 {"name":"user>>>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa>>>traffic>>>uplink","value":77}
	]}`
	s, err := parseObservation(base+header+output, time.Now())
	if err != nil || s.XrayStats == nil || s.XrayStats.Epoch != xrayEpoch || len(s.XrayStats.Users) != 2 {
		t.Fatal("missing or unexpected counters", err)
	}
	if u := s.XrayStats.Users[label]; u.Up != 77 || u.Down != 80 || s.XrayStats.Users[strings.Repeat("b", 32)].Up != 0 {
		t.Fatal("directions or default zero incorrect")
	}
	if b, err := json.Marshal(s); err != nil || strings.Contains(string(b), label) {
		t.Fatal("exposed device counters")
	}
	if empty := parseXrayStats(xrayEpoch, []byte("{}")); empty == nil || len(empty.Users) != 0 {
		t.Fatal("empty result should establish zero baseline")
	}
	for _, bad := range []string{
		"XRAY_STA", "XRAY_STATS unknown\n{}", header + "null", header + `{"stat":null}`, header + output[:100],
		header + strings.Replace(output, `"value":80`, `"value":-1`, 1),
		header + strings.Replace(output, `"value":80`, `"value":9223372036854775808`, 1),
		header + strings.Replace(output, "downlink", "uplink", 1),
	} {
		s, err := parseObservation(base+bad, time.Now())
		if err != nil || s.XrayStats != nil || s.Xray == nil || !*s.Xray || s.Site == nil || !*s.Site || s.CPU != 100 {
			t.Fatal("bad stats changed the host observation")
		}
	}
}

func TestMonitorOutputLimit(t *testing.T) {
	var out limitedOutput
	payload := make([]byte, monitorOutputLimit+1)
	if n, err := out.Write(payload); err != nil || n != len(payload) || out.b.Len() != 16<<10 {
		t.Fatal("ordinary command output limit changed")
	}
	var rows []string
	for i := range 400 {
		rows = append(rows, fmt.Sprintf(`{"name":"user>>>%032x>>>traffic>>>uplink","value":1}`, i))
	}
	base := monitorHost + "XRAY 1\nSITE 0\nEND\nXRAY_STATS " + xrayEpoch + "\n"
	response := base + `{"stat":[` + strings.Join(rows, ",") + `]}`
	out = limitedOutput{limit: monitorOutputLimit}
	out.Write([]byte(response))
	s, err := parseObservation(out.b.String(), time.Now())
	if err != nil || s.XrayStats == nil || len(s.XrayStats.Users) != len(rows) {
		t.Fatal("large counter list was truncated")
	}
	out = limitedOutput{limit: monitorOutputLimit}
	out.Write([]byte(base + `{"stat":[`))
	out.Write(payload)
	s, err = parseObservation(out.b.String(), time.Now())
	if out.b.Len() != monitorOutputLimit || err != nil || s.XrayStats != nil || s.Cores != 2 {
		t.Fatal("truncated optional output lost the host observation")
	}
}

func TestMonitorPressureBeforeDocker(t *testing.T) {
	part, _, ok := strings.Cut(monitorScript, "exec 9>")
	if !ok {
		t.Fatal("missing probe")
	}
	path := t.TempDir() + "/psi"
	for _, tt := range []struct {
		value   string
		stalled bool
	}{{"19.99", false}, {"20.01", true}, {"0.00", false}} {
		if err := os.WriteFile(path, []byte("some avg10=98.00 avg60=90.20\nfull avg10="+tt.value+" avg60=22.00\n"), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-c", strings.ReplaceAll(part, "/proc/pressure/memory", `"$1"`), "--", path)
		out, err := cmd.CombinedOutput()
		if (err != nil) != tt.stalled || (strings.TrimSpace(string(out)) == "CUCHI_ERROR_memory_pressure") != tt.stalled {
			t.Fatalf("PSI %s: %v %q", tt.value, err, out)
		}
	}
}

func TestMonitorXrayOptIn(t *testing.T) {
	// Execute the probe with a fake Docker CLI, without host access or root.
	_, tail, ok := strings.Cut(monitorScript, "\nxray_id=\n")
	if !ok {
		t.Fatal("missing Xray probe")
	}
	const mock = `set -euo pipefail
exec 3>&2
mode=$3
timeout() { shift 3; "$@"; }
ps(){ [[ $mode == legacy ]] && return 1; printf 'xray 64\nxray 2\ncaddy 32\nother 72\n'; }
docker(){
 if [[ $1 == exec ]];then
  echo "$*" >&3
  echo '{}'
  [[ $mode != failed ]]
 elif [[ $4 == cuchi-xray ]];then
  if [[ $mode == foreign ]];then echo "cid true stranger"
  elif [[ $mode == stopped ]];then echo "cid false owner"
  elif [[ $mode == xhttp && $3 != *io.cuchi.xhttp* ]];then echo "cid true "
  else echo "cid true owner"; fi
 elif [[ $4 == cid ]];then
  if [[ $mode == legacy ]];then echo "2026-01-02T03:04:05Z "
  else echo "2026-01-02T03:04:05Z 1";fi
 else return 1;fi
}
xray_id=
`
	for _, mode := range []string{"foreign", "stopped", "legacy", "failed", "xray", "xhttp"} {
		t.Run(mode, func(t *testing.T) {
			var executed strings.Builder
			cmd := exec.Command("bash", "-c", mock+tail, "--", "owner", xray.StatsAddress, mode)
			cmd.Stderr = &executed
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			wantRunning := mode != "foreign" && mode != "stopped"
			wantExec := wantRunning && mode != "legacy"
			wantCommand := ""
			if wantExec {
				wantCommand = "exec cid /usr/local/bin/xray api statsquery --server=" + xray.StatsAddress + " -timeout 2 -pattern user>>>\n"
			}
			if executed.String() != wantCommand {
				t.Fatal("unexpected stats query", executed.String())
			}
			s, err := parseObservation(monitorHost+string(out), time.Now())
			if err != nil || s.Xray == nil || *s.Xray != wantRunning || (s.XrayStats != nil) != (wantExec && mode != "failed") {
				t.Fatal("incorrect host or device telemetry", err)
			}
			if wantExec && (s.XrayRSS != 66*1024 || s.CaddyRSS != 32*1024) || !wantExec && (s.XrayRSS != 0 || s.CaddyRSS != 0) {
				t.Fatal("unexpected process memory", s.XrayRSS, s.CaddyRSS)
			}
		})
	}
}
