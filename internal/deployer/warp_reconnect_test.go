package deployer

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

func TestReconnectWarpRejectsInvalidInputs(t *testing.T) {
	for _, v := range []struct {
		id, protocol string
		revision     int64
	}{{"../bad", "xhttp", 1}, {cryptobox.ID(), "awg", 0}, {cryptobox.ID(), "reality", 1}} {
		if got := (SSH{}).ReconnectWarp(t.Context(), Credentials{}, v.id, v.protocol, v.revision); got != "configuration" {
			t.Errorf("unexpected result %q", got)
		}
	}
}

func reconnectFixture(t *testing.T, mode string) (string, string) {
	t.Helper()
	root := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("generation", []byte("7\n"))
	write("config/egress-mode", []byte(mode+"\n"))
	write("xhttp/current", []byte("release.abcdefgh 7\n"))
	key := xray.Generate()
	identity := cryptobox.ID()
	var raw []byte
	var err error
	if mode == "warp" {
		conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = engage.cloudflareclient.com:2408\nAllowedIPs = 0.0.0.0/0\n", awg.NewKeys().Private, awg.NewKeys().Public)
		warp, e := egress.Parse(conf)
		if e != nil {
			t.Fatal(e)
		}
		raw, _, err = xray.XHTTPWarpConfigs("site.example", key.Short, identity, nil, warp)
	} else {
		raw, _, err = xray.XHTTPConfigs("site.example", key.Short, identity, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	file := "xhttp/release.abcdefgh/server.json"
	write(file, raw)
	return root, filepath.Join(root, file)
}

func reconnectTestScript() string {
	s := strings.Replace(warpReconnect, `base="/opt/cu-chi/$id"`, `base=$6`, 1)
	return strings.ReplaceAll(s, "lock /run/lock/", `lock "$base"/`)
}

// Keep Docker calls in the shell for these tests so no negative test can
// reach the machine's Docker daemon.
const reconnectDockerStub = `
flock() { if [[ $scenario == busy ]]; then return 75; fi; }
timeout(){
    if [[ $1 == -k ]]; then shift 3; else shift; fi
    "$@"
}
docker(){
    local owner="$id" run=true
    if [[ $scenario == foreign ]]; then owner=other; fi
    if [[ $scenario == stopped ]]; then run=false; fi
    case "$1 $2" in
      'network inspect') echo "$id" ;;
      'image inspect') echo digest ;;
      'container inspect')
        case "$4" in
          '{{.Id}}') if [[ $5 == cuchi-site ]]; then printf '%064d\n' 2; else printf '%064d\n' 1; fi ;;
          '{{.Config.Image}}') printf 'ghcr.io/netherquartz/cu-chi-awg@sha256:%064d\n' 0 ;;
          *io.cuchi.server*) echo "$owner digest cuchi-awg $run bind false $base/config" ;;
          *io.cuchi.xhttp*) echo "$owner digest cuchi-xhttp $run" ;;
          *io.cuchi.release*)
            local path="$file"
            if [[ $scenario == mount ]];then path=other;fi
            echo "$release "'["run","-c","/config.json"]'" bind false $path" ;;
          '{{.State.Running}}') echo true ;;
          *) exit 98 ;;
        esac ;;
      'restart -t'|exec\ *)
        echo "$*" >>"$calls"
        if [[ $scenario == failure ]];then return 1; fi
        if [[ $scenario == runtime_mode ]];then return 78; fi ;;
      *) exit 98 ;;
    esac
}
`

func TestWarpReconnectFences(t *testing.T) {
	for _, protocol := range []string{"awg", "xhttp"} {
		for _, test := range []struct{ name, want string }{
			{"ok", "OK"}, {"foreign", "INVALID"}, {"stopped", "INVALID"}, {"direct", "INVALID"},
			{"busy", "BUSY"}, {"stale", "BUSY"}, {"failure", ""}, {"pending", "BUSY"}, {"mount", "INVALID"}, {"runtime_mode", "INVALID"},
		} {
			if (protocol == "awg" && (test.name == "pending" || test.name == "mount")) || (protocol == "xhttp" && test.name == "runtime_mode") {
				continue
			}
			t.Run(protocol+"/"+test.name, func(t *testing.T) {
				mode, rev := "warp", "7"
				if test.name == "direct" {
					mode = "direct"
				}
				if test.name == "stale" {
					rev = "6"
				}
				root, _ := reconnectFixture(t, mode)
				if test.name == "pending" {
					if err := os.WriteFile(filepath.Join(root, "xhttp/pending"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				calls := filepath.Join(root, "calls")
				cmd := exec.CommandContext(t.Context(), "bash", "-c", reconnectDockerStub+reconnectTestScript(), "--", cryptobox.ID(), protocol, rev, xray.Image, siteImage, root)
				cmd.Env = append(os.Environ(), "calls="+calls, "scenario="+test.name)
				out, err := cmd.CombinedOutput()
				if test.want == "" {
					if err == nil || len(out) != 0 {
						t.Fatal("failed Docker operation not propagated")
					}
				} else if err != nil || string(out) != "WARP_RECONNECT_"+test.want+"\n" {
					t.Fatalf("unexpected result, want %s, error %v", test.want, err)
				}
				raw, _ := os.ReadFile(calls)
				ops := strings.TrimSpace(string(raw))
				if test.name != "ok" && test.name != "failure" && test.name != "runtime_mode" {
					if len(ops) > 0 {
						t.Fatal("operation reached a stale, unowned or ineligible container")
					}
					return
				}
				cid := fmt.Sprintf("%064d", 1)
				if protocol == "xhttp" {
					if ops != "restart -t 3 "+cid {
						t.Fatal("expected only a restart of the validated backend")
					}
				} else if !strings.HasPrefix(ops, "exec "+cid+" sh -ec") || !strings.Contains(ops, "/usr/local/bin/cuchi-egress warp") || !strings.Contains(ops, "wg set warp0 listen-port 0") || strings.Contains(ops, "direct") {
					t.Fatal("expected only the WARP interface to reconnect")
				}
			})
		}
	}
}

func TestWarpReconnectDNSPolicy(t *testing.T) {
	for _, name := range []string{"legacy", "unknown-resolver", "mixed-lists", "no-parallel", "no-force", "wrong-family", "wrong-inbound"} {
		t.Run(name, func(t *testing.T) {
			root, file := reconnectFixture(t, "warp")
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(raw, &cfg); err != nil {
				t.Fatal(err)
			}
			dns := cfg["dns"].(map[string]any)
			warp := cfg["outbounds"].([]any)[1].(map[string]any)
			settings := warp["settings"].(map[string]any)
			switch name {
			case "legacy":
				delete(warp, "targetStrategy")
				delete(dns, "enableParallelQuery")
				dns["servers"] = []string{"1.1.1.1"}
				settings["remoteDNS"] = dns["servers"]
			case "unknown-resolver":
				dns["servers"] = []string{"1.1.1.1", "1.0.0.1", "localhost"}
				settings["remoteDNS"] = dns["servers"]
			case "mixed-lists":
				settings["remoteDNS"] = []string{"1.1.1.1"}
			case "no-parallel":
				dns["enableParallelQuery"] = false
			case "no-force":
				delete(warp, "targetStrategy")
			case "wrong-family":
				warp["targetStrategy"] = "ForceIPv6"
			case "wrong-inbound":
				rules := cfg["routing"].(map[string]any)["rules"].([]any)
				rules[0].(map[string]any)["inboundTag"] = []string{"wrong"}
			}
			raw, err = json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, raw, 0600); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(root, "calls")
			cmd := exec.CommandContext(t.Context(), "bash", "-c", reconnectDockerStub+reconnectTestScript(), "--", cryptobox.ID(), "xhttp", "7", xray.Image, siteImage, root)
			cmd.Env = append(os.Environ(), "calls="+calls, "scenario=ok")
			out, err := cmd.CombinedOutput()
			want, operations := "WARP_RECONNECT_INVALID\n", ""
			if name == "legacy" {
				want, operations = "WARP_RECONNECT_OK\n", fmt.Sprintf("restart -t 3 %064d\n", 1)
			}
			got, _ := os.ReadFile(calls)
			if err != nil || string(out) != want || string(got) != operations {
				t.Fatalf("unexpected reconnect decision, want %q, error %v", want, err)
			}
		})
	}
}
