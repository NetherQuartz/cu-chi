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

	"github.com/NetherQuartz/cu-chi/internal/xray"
)

// Caddy 2.11.9, official multi-architecture manifest.
const siteImage = "docker.io/library/caddy@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"

//go:embed site/Caddyfile
var caddyTemplate string

//go:embed site/index.html
var publicSite []byte

//go:embed xhttp.sh
var xhttpApply string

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

func (SSH) ApplyXHTTP(ctx context.Context, c Credentials, id string, revision int64, k xray.Identity, domain string, users []string, probe string, initial bool) (string, error) {
	ip, err := netip.ParseAddr(c.Host)
	if err != nil || !ip.Is4() || c.Port == 443 || !idRE.MatchString(id) || revision <= 0 {
		return "", errors.New("invalid XHTTP deployment")
	}
	server, cl, err := xray.XHTTPConfigs(domain, k.Short, probe, users)
	if err != nil {
		return "", err
	}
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
	client, err := dial(ctx, c)
	if err != nil {
		return "", err
	}
	defer client.Close()
	out, err := run(ctx, client, c.User, xhttpApply, []string{id, strconv.FormatInt(revision, 10), xray.Image, siteImage, domain}, bundle)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "CUCHI_XHTTP_OK") {
		return "", errors.New("xhttp_runtime_failed")
	}
	return domain, nil
}
