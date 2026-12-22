// Package reachability checks the public site from the portal, independently of SSH.
package reachability

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/xray"
)

type Result struct {
	DNS     string `json:"dns"`
	Site    string `json:"site"`
	Control string `json:"control"`
}

const (
	controlDomain = "connectivitycheck.gstatic.com"
	controlPath   = "/generate_204"
)

type probe struct {
	lookup func(context.Context, string, string) ([]netip.Addr, error)
	dial   func(context.Context, string, string) (net.Conn, error)
	allow  func(netip.Addr) bool
	roots  *x509.CertPool
}

// Check tests an inventory address. DNS answers never select the target.
func Check(ctx context.Context, ip, domain string) Result {
	p := probe{
		lookup: net.DefaultResolver.LookupNetIP,
		dial:   (&net.Dialer{}).DialContext,
		allow:  publicIPv4,
	}
	return p.check(ctx, ip, domain)
}

// IsGlobalUnicast still accepts several IANA special-purpose IPv4 blocks.
func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, cidr := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.175.48.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	} {
		if netip.MustParsePrefix(cidr).Contains(ip) {
			return false
		}
	}
	return true
}

func (p probe) check(ctx context.Context, ip, domain string) Result {
	target, err := netip.ParseAddr(ip)
	if err != nil || !p.allow(target) || !xray.ValidDomain(domain) {
		return Result{DNS: "error", Site: "invalid", Control: "skipped"}
	}

	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	result := Result{Control: "skipped"}
	var wg sync.WaitGroup
	wg.Go(func() {
		result.DNS = p.compareDNS(ctx, target, domain)
	})
	// Reserve three seconds for a control request even if the site stalls.
	siteCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	result.Site = p.https(siteCtx, target, domain, true)
	stop()
	wg.Wait()
	if (result.Site != "ok" && result.Site != "content") || result.DNS != "ok" {
		result.Control = p.control(ctx)
	}
	return result
}

func (p probe) compareDNS(ctx context.Context, ip netip.Addr, domain string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	addrs, err := p.lookup(ctx, "ip", domain+".")
	if err != nil || len(addrs) == 0 {
		return "error"
	}
	for _, addr := range addrs {
		if addr.Unmap() != ip {
			return "mismatch"
		}
	}
	return "ok"
}

func (p probe) control(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := p.lookup(ctx, "ip4", controlDomain+".")
	if err != nil || len(addrs) == 0 {
		return "dns"
	}
	for _, addr := range addrs {
		if !p.allow(addr.Unmap()) {
			return "dns"
		}
	}
	return p.https(ctx, addrs[0].Unmap(), controlDomain, false)
}

func (p probe) https(ctx context.Context, ip netip.Addr, domain string, checkDocument bool) string {
	conn, err := p.dial(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
	if err != nil {
		return "tcp"
	}
	defer conn.Close()
	secure := tls.Client(conn, &tls.Config{
		ServerName: domain, RootCAs: p.roots, MinVersion: tls.VersionTLS12,
	})
	if err := secure.HandshakeContext(ctx); err != nil {
		return "tls"
	}

	// A single request on this verified connection. No proxy, redirects,
	// cookies, response decompression or connection reuse.
	tr := &http.Transport{
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return secure, nil
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 32 << 10,
	}
	path, status := "/", http.StatusOK
	if !checkDocument {
		path, status = controlPath, http.StatusNoContent
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+path, nil)
	if err != nil {
		return "http"
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return "http"
	}
	defer res.Body.Close()
	if res.StatusCode != status {
		return "http"
	}
	if checkDocument {
		const maxBody = 64 << 10
		body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		if err != nil {
			return "http"
		}
		if len(body) > maxBody || !deployer.SiteMatches(body) {
			return "content"
		}
	}
	return "ok"
}
