package deployer

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

func checkXrayStats(t *testing.T, container, id string) {
	t.Helper()
	started, err := exec.Command("docker", "inspect", "-f", "{{.State.StartedAt}}", container).Output()
	if err != nil {
		t.Fatal("could not read Xray startup time", err)
	}
	raw, err := exec.Command("docker", "exec", container, "/usr/local/bin/xray", "api", "statsquery", "--server="+xray.StatsAddress, "-timeout", "2", "-pattern", "user>>>").Output()
	if err != nil {
		t.Fatal("could not read local Xray statistics", err)
	}
	stats := parseXrayStats(strings.TrimSpace(string(started)), raw)
	if stats == nil {
		t.Fatal("production monitor did not recognize Xray statistics")
	}
	if id == "" {
		if len(stats.Users) != 0 {
			t.Fatal("health check counted as device traffic")
		}
		return
	}
	traffic := stats.Users[xray.StatsLabel(id)]
	if len(stats.Users) != 1 || traffic.Up <= 0 || traffic.Down <= 0 {
		t.Fatal("missing Xray user traffic or unexpected counter names")
	}
}

// Run the actual production installer on the disposable Ubuntu GitHub runner.
func TestXrayDeployment(t *testing.T) {
	if os.Getenv("XRAY_DEPLOY_TEST") != "true" {
		t.Skip("requires disposable Linux Docker runner")
	}
	id := cryptobox.ID()
	run := func(script string, args ...string) *exec.Cmd {
		return exec.Command("sudo", append([]string{"bash", "-c", script, "--"}, args...)...)
	}
	t.Cleanup(func() {
		run(`for c in cuchi-xray cuchi-xray-probe cuchi-xray-previous; do if [ "$(docker inspect -f '{{index .Config.Labels "io.cuchi.xray"}}' "$c" 2>/dev/null)" = "$1" ]; then docker rm -f "$c"; fi; done; rm -rf "/opt/cu-chi/$1/xray"`, id).Run()
	})
	out, e := run(targetProbe).Output()
	if e != nil || len(strings.Fields(string(out))) == 0 {
		t.Fatal("TLS target selection failed", e)
	}
	k := xray.Generate()
	for _, domain := range strings.Fields(string(out)) {
		probe, device := cryptobox.ID(), cryptobox.ID()
		server, client, e := xray.Configs(k, domain, probe, []string{device})
		if e != nil {
			t.Fatal(e)
		}
		// Exercise counters on the installer's existing HTTPS test request.
		client = bytes.Replace(client, []byte(probe), []byte(device), 1)
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for name, data := range map[string][]byte{"server.json": server, "client.json": client} {
			tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))})
			tw.Write(data)
		}
		tw.Close()
		cmd := run(xrayApply, id, "1", xray.Image)
		cmd.Stdin = &b
		out, e := cmd.CombinedOutput()
		if e == nil && strings.Contains(string(out), "CUCHI_XRAY_OK") {
			checkXrayStats(t, "cuchi-xray", device)
			return
		}
		t.Logf("apply on %s: %s", domain, out)
	}
	t.Fatal("REALITY data-plane probe failed for available targets")
}
