package xray

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestSiteDomain(t *testing.T) {
	for _, domain := range []string{"photos.example", "www.test.example", "xn--bcher-kva.example"} {
		if !ValidDomain(domain) {
			t.Fatal(domain)
		}
	}
	for _, domain := range []string{"", "a", "local.host:80", "localhost", "site.local", "http://host.example", "*.example", "host.example/", "site..example", "name with space.example", "-abc.example", "abc-.example", "site.12", "127.0.0.1", "::1", "name.example\nimport other", "{env.DOMAIN}", strings.Repeat("a", 64) + ".example"} {
		if ValidDomain(domain) {
			t.Fatalf("accepted %q", domain)
		}
	}
}

func TestSiteProfileAndProbeAgree(t *testing.T) {
	const name = "www.example.org"
	k := Generate()
	id := ClientID([]byte("test client"), "test server")
	probe := ClientID([]byte("test probe"), "test server")
	link, err := url.Parse(XHTTPLink(id, name, k.Short, "Тестовый сервер"))
	if err != nil {
		t.Fatal(err)
	}
	q := link.Query()
	if link.Hostname() != name || link.Port() != "443" || link.User.Username() != id || link.Fragment != "Тестовый сервер" || q.Get("type") != "xhttp" || q.Get("security") != "tls" || q.Get("sni") != name || q.Get("host") != name || q.Get("mode") != "packet-up" || q.Get("alpn") != "h2" || q.Get("encryption") != "none" || q.Has("flow") || q.Has("pbk") || q.Has("allowInsecure") {
		t.Fatal("incorrect XHTTP link")
	}
	server, client, err := XHTTPConfigs(name, k.Short, probe, []string{id})
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range [][]byte{server, client} {
		text := string(b)
		if !json.Valid(b) || !strings.Contains(text, q.Get("path")) || !strings.Contains(text, probe) || !strings.Contains(text, name) || strings.Contains(text, "vision") || strings.Contains(text, "allowInsecure") || strings.Contains(text, k.Private) {
			t.Fatalf("invalid configuration %d", i)
		}
	}
	if !strings.Contains(string(server), id) || strings.Contains(string(client), id) || !strings.Contains(string(client), `"security":"tls"`) {
		t.Fatal("mismatched users or TLS")
	}
	if _, _, err = XHTTPConfigs(name, "bad/path", probe, nil); err == nil {
		t.Fatal("untrusted path accepted")
	}
}
