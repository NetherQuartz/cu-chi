package deployer

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

func TestXHTTPHealthResults(t *testing.T) {
	if err := exec.Command("bash", "-n", "-c", xhttpHealth).Run(); err != nil {
		t.Fatal(err)
	}
	for _, result := range []string{"ok", "off", "data", "configuration", "skipped", "management"} {
		if got := xhttpProbeResult("XHTTP_HEALTH_" + result + "\n"); got != result {
			t.Errorf("%s became %s", result, got)
		}
	}
	for _, unexpected := range []string{"", "ok", "XHTTP_HEALTH_unknown", "XHTTP_HEALTH_ok\nerror", "XHTTP_HEALTH_host_key_mismatch"} {
		if xhttpProbeResult(unexpected) != "management" {
			t.Fatal("unexpected response accepted")
		}
	}
	for _, args := range []struct {
		id     string
		rev    int64
		domain string
	}{{"../node", 1, "site.example"}, {cryptobox.ID(), 0, "site.example"}, {cryptobox.ID(), 1, "https://site.example"}} {
		if got := (SSH{}).ProbeXHTTPWarp(t.Context(), Credentials{}, args.id, args.rev, args.domain); got != "configuration" {
			t.Fatal("invalid probe inputs accepted")
		}
	}
}

func TestXHTTPHealthBusy(t *testing.T) {
	script := "flock(){ return 75; }\n" + strings.Replace(xhttpHealth, "/run/lock/cuchi-xray.lock", "/dev/null", 1)
	out, err := exec.Command("bash", "-c", script, "--", cryptobox.ID(), "1", xray.Image, siteImage, "site.example", "{}").CombinedOutput()
	if err != nil || string(out) != "XHTTP_HEALTH_skipped\n" {
		t.Fatal("busy deployment lock should skip the probe")
	}
}

func TestXHTTPHealthRejectsAmbiguousIdentity(t *testing.T) {
	const domain = "site.example"
	technical, device := cryptobox.ID(), cryptobox.ID()
	server, _, err := xray.XHTTPConfigs(domain, xray.Generate().Short, technical, []string{device})
	if err != nil {
		t.Fatal(err)
	}
	_, template, err := xray.XHTTPConfigs(domain, "0000000000000000", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, part, found := strings.Cut(xhttpHealth, "config=$(python3 ")
	code, _, end := strings.Cut(part, "\n# Feed the client")
	if !found || !end {
		t.Fatal("probe template setup not found")
	}
	script := `exec 2>/dev/null
file=$1 domain=$2 template=$3
finish(){ echo "$1"; exit 0; }
config=$(python3 ` + code
	file := filepath.Join(t.TempDir(), "server.json")
	for name, altered := range map[string][]byte{
		"no probe":         bytes.Replace(server, []byte(`"id":"`+technical+`"`), []byte(`"id":"`+technical+`","email":"label"`), 1),
		"two unlabelled":   bytes.Replace(server, []byte(`"email":"`+xray.StatsLabel(device)+`",`), nil, 1),
		"same as a device": bytes.Replace(server, []byte(technical), []byte(device), 1),
		"invalid id":       bytes.Replace(server, []byte(technical), []byte("malformed"), 1),
	} {
		if err := os.WriteFile(file, altered, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("bash", "-c", script, "--", file, domain, string(template)).CombinedOutput()
		if err != nil || string(out) != "configuration\n" {
			t.Errorf("%s was not rejected cleanly", name)
		}
	}
}

func TestXHTTPHealthEvidence(t *testing.T) {
	_, tail, ok := strings.Cut(xhttpHealth, "proxy=(")
	code, _, end := strings.Cut(tail, "\n# A failed or killed")
	if !ok || !end {
		t.Fatal("missing proxy check")
	}
	script := `set -euo pipefail
pid=123
trace_response=$1
web=$2
nsenter(){
 [[ "$*" == *"--socks5-hostname 127.0.0.1:1080"* ]] || return 1
 case "${!#}" in
 https://1.1.1.1/cdn-cgi/trace) printf '%s' "$trace_response";;
 https://example.org/) printf '\n%s' "$web";;
 *) return 1;;
 esac
}
proxy=(` + code + "\nprintf '%s' \"$result\""
	for _, tc := range []struct{ trace, web, want string }{
		{"warp=on\n200", "200", "ok"}, {"warp=plus\n200", "200", "ok"}, {"warp=off\n200", "200", "off"},
		{"warp=off\n302", "200", "data"}, {"warp=on\n200", "503", "data"}, {"notwarp=on\n200", "200", "data"},
		{"warp=on\nwarp=off\n200", "200", "data"}, {"warp=on\n301", "200", "data"}, {"", "200", "data"},
	} {
		out, err := exec.Command("bash", "-c", script, "--", tc.trace, tc.web).CombinedOutput()
		if err != nil || string(out) != tc.want {
			t.Errorf("%+v => %q (%v)", tc, out, err)
		}
	}
}

// The actual probe runs over a real XHTTP connection. An internal Docker
// network and a private CA keep both HTTPS controls entirely inside the test.
func TestXHTTPDeploymentHealth(t *testing.T) {
	if os.Getenv("XHTTP_DEPLOY_TEST") != "true" {
		t.Skip("requires disposable Docker runner")
	}
	const domain = "clock.example"
	root := t.TempDir()
	ca := fixtureTLS(t, root, domain, "example.org", "1.1.1.1")
	id := cryptobox.ID()
	prefix := "probe-" + id[:8] + "-"
	backend, site, network := prefix+"xray", prefix+"site", prefix+"xhttp"
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), "docker", args...).Output()
		if err != nil {
			t.Fatalf("docker %s: %v", args[0], err)
		}
		return strings.TrimSpace(string(out))
	}
	// Keep cold image downloads separate from container IDs on clean runners.
	// The production probe itself must always use the local image.
	for _, image := range []string{siteImage, xray.Image} {
		if exec.CommandContext(t.Context(), "docker", "image", "inspect", image).Run() != nil {
			docker("pull", image)
		}
	}
	label := "io.cuchi.xhttp=" + id
	docker("network", "create", "--internal", "--label", label, network)
	t.Cleanup(func() {
		exec.Command("docker", "rm", "-f", site, backend).Run()
		exec.Command("docker", "network", "rm", network).Run()
	})
	write := func(file string, b []byte) string {
		t.Helper()
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const release = "release.1234abcd"
	write("current", []byte(release+" 19\n"))
	write("controls/index.html", []byte("control"))
	write("controls/cdn-cgi/trace", []byte("warp=on\n"))
	k := xray.Generate()
	config := siteConfig(domain, k.Short)
	config = config[:strings.Index(config, "    tls {")] + "    tls /fixture/site.pem /fixture/site.key\n" + config[strings.Index(config, "    @xhttp "):]
	config = strings.ReplaceAll(config, "cuchi-xray", backend)
	config = strings.Replace(config, "    admin off", "    admin off\n    default_sni "+domain, 1)
	config += `
https://:9443 {
    tls /fixture/site.pem /fixture/site.key
    root * /controls
    file_server
}
`
	caddy := write("Caddyfile", []byte(config))
	common := []string{"run", "-d", "--network", network, "--label", label, "--user=65532:65532", "--cap-drop=ALL", "--read-only", "--security-opt=no-new-privileges"}
	siteID := docker(append(common, "--name", site, "--tmpfs", "/config:uid=65532,gid=65532", "--tmpfs", "/data:uid=65532,gid=65532", "-v", caddy+":/etc/caddy/Caddyfile:ro", "-v", root+"/site.pem:/fixture/site.pem:ro", "-v", root+"/site.key:/fixture/site.key:ro", "-v", root+"/controls:/controls:ro", siteImage)...)
	controlIP := docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", siteID)
	technical, device := cryptobox.ID(), cryptobox.ID()
	raw, _, err := xray.XHTTPConfigs(domain, k.Short, technical, []string{device})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err = json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	// No external exit. All destinations terminate at the fixture's TLS port.
	delete(cfg, "routing")
	cfg["outbounds"] = []any{map[string]any{"protocol": "freedom", "settings": map[string]any{
		"redirect":   controlIP + ":9443",
		"finalRules": []any{map[string]any{"action": "allow", "ip": []string{controlIP}, "port": 9443}},
	}}}
	raw, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	file := write(release+"/server.json", raw)
	serverID := docker(append(common, "--name", backend, "--label", "io.cuchi.release="+release, "-v", file+":/config.json:ro", xray.Image, "run", "-c", "/config.json")...)
	_, blank, err := xray.XHTTPConfigs(domain, "0000000000000000", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := json.Marshal(strings.Split(strings.TrimSpace(string(ca)), "\n"))
	template := bytes.Replace(blank, []byte(`"tlsSettings":{`), []byte(`"tlsSettings":{"certificates":[{"usage":"verify","certificate":`+string(lines)+`}],`), 1)
	script := strings.ReplaceAll(xhttpHealth, "cuchi-", prefix)
	script = strings.Replace(script, `base="/opt/cu-chi/$id/xhttp"`, `base=$7`, 1)
	script = strings.Replace(script, "/run/lock/"+prefix+"xray.lock", `"$base/lock"`, 1)
	script = strings.Replace(script, "curl -q", `curl -q --cacert "$base/root.pem"`, 1)
	if runtime.GOOS == "darwin" {
		// Docker Desktop hides Linux namespaces inside a VM. Join the test
		// client's namespaces in a disposable local tool container.
		script = `flock(){ return 0; }
ss(){ return 1; }
nsenter(){
 shift 3
 docker run --rm --pull=never --network "container:$cid" --pid "container:$cid" --user 65532:65532 -v "$base/root.pem:$base/root.pem:ro" cuchi-firewall-fixture:local "$@" | sed "s/pid=1,/pid=$pid,/g"
}
` + script
	}
	probe := func(rev, host, want string) {
		t.Helper()
		argv := []string{"bash", "-c", script, "--", id, rev, xray.Image, siteImage, host, string(template), root}
		if runtime.GOOS == "linux" {
			argv = append([]string{"sudo"}, argv...)
		}
		cmd := exec.CommandContext(t.Context(), argv[0], argv[1:]...)
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != "XHTTP_HEALTH_"+want+"\n" {
			t.Fatalf("probe want %q got %q (%v)", want, xhttpProbeResult(string(out)), err)
		}
		if docker("ps", "-aq", "--filter", "label=io.cuchi.xhttp-health="+id) != "" {
			t.Fatal("probe container leaked")
		}
	}
	probe("18", domain, "skipped")
	probe("19", "other.example", "configuration")
	probe("19", domain, "ok")
	write("controls/cdn-cgi/trace", []byte("warp=off\n"))
	probe("19", domain, "off")
	write("controls/cdn-cgi/trace", []byte("warp=plus\n"))
	if err = os.Remove(filepath.Join(root, "controls/index.html")); err != nil {
		t.Fatal(err)
	}
	probe("19", domain, "data")
	checkXrayStats(t, backend, "")
	for name, cid := range map[string]string{backend: serverID, site: siteID} {
		if docker("inspect", "-f", "{{if .State.Running}}{{.Id}}{{end}}", name) != cid {
			t.Fatal("working service changed")
		}
	}
}
