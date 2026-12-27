package deployer

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"strconv"
	"strings"

	"github.com/NetherQuartz/cu-chi/internal/awg"
)

//go:embed health.sh
var healthTemplate string

var healthScript = strings.Replace(healthTemplate, "# WARP_METRICS", warpMetrics, 1)

//go:embed warp_check_awg.sh
var warpAWGSetup string

func warpAWGScript() string {
	return warpAWGSetup + "\n" + warpChecks + "\nwarp_controls\n"
}

// Probe touches only a fresh synthetic peer, under the deployment lock. It never
// reconciles user peers, restarts a runtime, or downloads an image.
func (ssh SSH) Probe(ctx context.Context, c Credentials, id string, generation int64, settings awg.Settings, expected string) string {
	return ssh.ProbeAWGDetails(ctx, c, id, generation, settings, expected).Result
}

func (SSH) ProbeAWGDetails(ctx context.Context, c Credentials, id string, generation int64, settings awg.Settings, expected string) WarpCheck {
	if !idRE.MatchString(id) || generation < 1 || (expected != "warp" && expected != "direct") {
		return WarpCheck{Result: "configuration"}
	}
	client, err := dial(ctx, c)
	if err != nil {
		if errors.Is(err, ErrHostKey) {
			return WarpCheck{Result: "host_key_mismatch"}
		}
		return WarpCheck{Result: "management"}
	}
	defer client.Close()
	key := awg.NewKeys()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	type entry struct{ name, data string }
	files := []entry{{"probe.conf", settings.Probe(key)}, {"psk", key.PSK + "\n"}}
	if expected == "warp" {
		files = append(files, entry{"warp-check.sh", warpAWGScript()})
	}
	for _, f := range files {
		if tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0600, Size: int64(len(f.data))}) != nil {
			return WarpCheck{Result: "configuration"}
		}
		if _, err = tw.Write([]byte(f.data)); err != nil {
			return WarpCheck{Result: "configuration"}
		}
	}
	if tw.Close() != nil {
		return WarpCheck{Result: "configuration"}
	}
	defer clear(b.Bytes())
	out, err := runWithOutputLimit(ctx, client, c.User, healthScript, []string{id, strconv.FormatInt(generation, 10), key.Public, expected}, b.Bytes(), warpReportLimit+1)
	if err != nil {
		return WarpCheck{Result: "management"}
	}
	switch strings.TrimSpace(out) {
	case "HEALTH_OK":
		if expected == "warp" {
			return WarpCheck{Result: "management"}
		}
		return WarpCheck{Result: "ok"}
	case "HEALTH_DATA":
		return WarpCheck{Result: "data"}
	case "HEALTH_BUSY":
		return WarpCheck{Result: "skipped"}
	default:
		if expected == "warp" {
			return warpEvidence(out)
		}
		return WarpCheck{Result: "management"}
	}
}
