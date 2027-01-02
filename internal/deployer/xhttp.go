package deployer

import (
	"archive/tar"
	"bytes"
	"context"
	_ "embed"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/egress"
	"github.com/NetherQuartz/cu-chi/internal/xray"
	"golang.org/x/crypto/ssh"
)

// Caddy 2.11.9, official multi-architecture manifest.
const siteImage = "docker.io/library/caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"

//go:embed site/Caddyfile
var caddyTemplate string

//go:embed site/index.html
var publicSite []byte

// SiteMatches verifies the public document installed by this application.
func SiteMatches(body []byte) bool {
	return bytes.Equal(body, publicSite)
}

//go:embed xhttp.sh
var xhttpTemplate string

//go:embed xray_egress.sh
var xrayEgress string

var xhttpApply = strings.Replace(xhttpTemplate, "# XRAY_EGRESS", xrayEgress, 1)

// Let the installer start a stopped daemon or restore missing containers.
// A wedged daemon can stall even read-only commands for the entire job.
const xhttpPreflight = `set -eu
if command -v docker >/dev/null && systemctl is-active --quiet docker; then
    if ! timeout -k 1 4 docker info >/dev/null ||
       ! timeout -k 1 4 docker ps --all --filter 'name=^/cuchi-' --quiet >/dev/null; then
        echo CUCHI_ERROR_docker_unavailable
        exit 1
    fi
fi
echo CUCHI_XHTTP_READY`

func checkXHTTPHost(ctx context.Context, client *ssh.Client, user string) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, err := run(ctx, client, user, xhttpPreflight, nil, nil)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "CUCHI_XHTTP_READY") {
		return errors.New("preflight response missing")
	}
	return nil
}

func domainMatches(addresses []netip.Addr, ip netip.Addr) bool {
	if len(addresses) == 0 || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, addr := range addresses {
		// net.Resolver may represent A records as IPv4-mapped IPv6.
		if addr.Unmap() != ip {
			return false
		}
	}
	return true
}

func siteArchive(server, client []byte, config string) ([]byte, error) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"server.json", server}, {"client.json", client}, {"Caddyfile", []byte(config)}, {"index.html", publicSite},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: file.name, Mode: 0600, Size: int64(len(file.data))}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(file.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func siteConfig(domain, short string) string {
	// The caller validates both values in XHTTPConfigs before substitution.
	return strings.NewReplacer("{{DOMAIN}}", domain, "{{SHORT}}", short).Replace(caddyTemplate)
}

func (SSH) ApplyXHTTP(ctx context.Context, c Credentials, id string, revision int64, k xray.Identity, domain string, users []string, probe string, initial bool, warp *egress.Config) (string, error) {
	ip, err := netip.ParseAddr(c.Host)
	if err != nil || !ip.Is4() || c.Port == 443 || !idRE.MatchString(id) || revision <= 0 {
		return "", errors.New("invalid XHTTP deployment")
	}
	var server, cl []byte
	mode := "direct"
	if warp != nil {
		mode = "warp"
		if warp.OutboundIP != "" {
			if warp.OutboundIP == c.Host {
				return "", errors.New("outbound_configuration_invalid")
			}
			mode = "outbound:" + warp.OutboundIP
		}
		server, cl, err = xray.XHTTPWarpConfigs(domain, k.Short, probe, users, *warp)
	} else {
		server, cl, err = xray.XHTTPConfigs(domain, k.Short, probe, users)
	}
	if err != nil {
		return "", err
	}
	defer clear(server)
	// A broken resolver must not by itself block later client revocations.
	if initial {
		dns, done := context.WithTimeout(ctx, 10*time.Second)
		addresses, lookupErr := net.DefaultResolver.LookupNetIP(dns, "ip", domain+".")
		done()
		if lookupErr != nil || !domainMatches(addresses, ip) {
			return "", errors.New("xhttp_dns_mismatch")
		}
	}
	bundle, err := siteArchive(server, cl, siteConfig(domain, k.Short))
	if err != nil {
		return "", err
	}
	defer clear(bundle)
	client, err := dial(ctx, c)
	if err != nil {
		return "", err
	}
	defer client.Close()
	if !initial {
		if err := checkXHTTPHost(ctx, client, c.User); err != nil {
			return "", err
		}
	}
	out, err := run(ctx, client, c.User, xhttpApply, []string{id, strconv.FormatInt(revision, 10), xray.Image, siteImage, domain, mode}, bundle)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "CUCHI_XHTTP_OK") {
		return "", errors.New("xhttp_runtime_failed")
	}
	return domain, nil
}
