package reachability

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	siteIP    = "192.0.2.1"
	controlIP = "192.0.2.2"
	siteName  = "www.example.com"
)

func TestInvalidTargetsDoNotReachNetwork(t *testing.T) {
	// No resolver or dialer. An attempt to use either would panic.
	p := probe{allow: publicIPv4}
	want := Result{DNS: "error", Site: "invalid", Control: "skipped"}
	for _, ip := range []string{
		"example.com", "127.0.0.1:443", "127.0.0.1", "0.1.1.1", "10.1.2.3",
		"::1", "::ffff:192.0.2.1", "2001:db8::1", "100.127.255.255", "169.254.169.254",
		"172.31.0.1", "192.168.3.4", "192.0.0.9", "192.0.2.1", "192.31.196.1",
		"192.52.193.1", "192.88.99.2", "192.175.48.1", "198.19.1.1",
		"198.51.100.1", "203.0.113.1", "224.1.2.3", "240.1.2.3", "255.255.255.255",
	} {
		if got := p.check(t.Context(), ip, siteName); got != want {
			t.Errorf("%s returned %+v", ip, got)
		}
	}
	p.allow = allowFixture
	for _, name := range []string{"localhost", "nas.local", "a.internal", "https://example.com", "example.com:444", "a.example.com@localhost", "a.example.com/path", "example.org\r\nFoo: x"} {
		if got := p.check(t.Context(), siteIP, name); got != want {
			t.Errorf("%q returned %+v", name, got)
		}
	}
}

func allowFixture(ip netip.Addr) bool {
	return ip.String() == siteIP || ip.String() == controlIP
}

func fixtureLookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	switch {
	case network == "ip" && host == siteName+".":
		return []netip.Addr{netip.MustParseAddr("::ffff:" + siteIP)}, nil
	case network == "ip4" && host == controlDomain+".":
		return []netip.Addr{netip.MustParseAddr(controlIP)}, nil
	}
	return nil, errors.New("unexpected lookup")
}

func localProbe(t *testing.T, handler http.HandlerFunc) probe {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{siteName, controlDomain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != r.Host || r.URL.RequestURI() != map[string]string{siteName: "/", controlDomain: controlPath}[r.Host] || r.Method != http.MethodGet ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("unexpected request %s %s%s with SNI %q", r.Method, r.Host, r.URL, r.TLS.ServerName)
		}
		handler(w, r)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	return probe{
		allow:  allowFixture,
		roots:  roots,
		lookup: fixtureLookup,
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp4" || (addr != siteIP+":443" && addr != controlIP+":443") {
				t.Errorf("unexpected dial %s %s", network, addr)
				return nil, errors.New("unexpected dial")
			}
			return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
		},
	}
}

func TestSitePinnedDespiteDNSFailure(t *testing.T) {
	document, err := os.ReadFile("../deployer/site/index.html")
	if err != nil {
		t.Fatal(err)
	}
	var controls atomic.Int32
	p := localProbe(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case siteName:
			w.Write(document)
		case controlDomain:
			controls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected host %s", r.Host)
		}
	})
	for _, tc := range []struct {
		name  string
		extra string
		want  Result
	}{
		{"normal", "", Result{"ok", "ok", "skipped"}},
		{"wrong A", "127.0.0.1", Result{"mismatch", "ok", "ok"}},
		{"unexpected AAAA", "2001:db8::1", Result{"mismatch", "ok", "ok"}},
		{"resolver error", "error", Result{"error", "ok", "ok"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controls.Store(0)
			p.lookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
				addrs, err := fixtureLookup(ctx, network, host)
				if host == siteName+"." && tc.extra != "" {
					if tc.extra == "error" {
						return nil, errors.New("DNS unavailable")
					}
					addrs = append(addrs, netip.MustParseAddr(tc.extra))
				}
				return addrs, err
			}
			if got := p.check(t.Context(), siteIP, siteName); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if n := controls.Load(); n > 1 || (n == 0) != (tc.want.Control == "skipped") {
				t.Fatalf("control requests: %d", n)
			}
		})
	}
}

func TestHTTPSFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		want Result
	}{
		{"untrusted", Result{"ok", "tls", "tls"}},
		{"redirect", Result{"ok", "http", "ok"}},
		{"unexpected document", Result{"ok", "content", "skipped"}},
		{"large body", Result{"ok", "content", "skipped"}},
		{"control error", Result{"ok", "http", "http"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			p := localProbe(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tc.name == "control error" {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if r.Host == controlDomain {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				switch tc.name {
				case "redirect":
					http.Redirect(w, r, "https://127.0.0.1/", http.StatusFound)
				case "large body":
					io.WriteString(w, strings.Repeat("x", 128<<10))
				default:
					io.WriteString(w, "<html></html>")
				}
			})
			if tc.name == "untrusted" {
				p.roots = x509.NewCertPool()
			}
			if got := p.check(t.Context(), siteIP, siteName); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if requests.Load() > 2 {
				t.Fatal("unexpected extra request")
			}
		})
	}
}

func TestRejectMixedControlAnswers(t *testing.T) {
	p := probe{
		allow: allowFixture,
		lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(controlIP), netip.MustParseAddr("169.254.169.254")}, nil
		},
	}
	if got := p.control(t.Context()); got != "dns" {
		t.Fatalf("got %s", got)
	}
}

func TestParallelChecksStopOnCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	started := make(chan string, 3)
	p := probe{
		allow: allowFixture,
		lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
			if host == siteName+"." {
				started <- host
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return fixtureLookup(ctx, network, host)
		},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			started <- addr
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	done := make(chan Result, 1)
	go func() { done <- p.check(ctx, siteIP, siteName) }()
	pending := map[string]bool{siteName + ".": true, siteIP + ":443": true}
	for len(pending) > 0 {
		select {
		case start := <-started:
			delete(pending, start)
		case <-ctx.Done():
			t.Fatalf("not started: %v", pending)
		}
	}
	cancel()
	select {
	case got := <-done:
		if got != (Result{"error", "tcp", "dns"}) {
			t.Fatalf("unexpected result %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("check ignored cancellation")
	}
}

func TestStalledBodyStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan struct{})
	closed := make(chan struct{})
	p := localProbe(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "partial")
		w.(http.Flusher).Flush()
		close(started)
		select {
		case <-r.Context().Done():
			close(closed)
		case <-time.After(3 * time.Second):
			t.Error("connection left open")
		}
	})
	done := make(chan string, 1)
	go func() { done <- p.https(ctx, netip.MustParseAddr(siteIP), siteName, true) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not reach test server")
	}
	cancel()
	select {
	case got := <-done:
		if got != "http" {
			t.Fatalf("got %s", got)
		}
	case <-time.After(time.Second):
		t.Fatal("stalled response ignored cancellation")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("connection not closed promptly")
	}
}
