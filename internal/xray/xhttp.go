package xray

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
)

var (
	dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	shortID  = regexp.MustCompile(`^[a-f0-9]{16}$`)
)

// Domain names also appear in Caddy's configuration. Accept only bare,
// lower-case ASCII DNS names (including IDNA A-labels), never URLs or IPs.
func ValidDomain(domain string) bool {
	if len(domain) > 253 || net.ParseIP(domain) != nil {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	last := labels[len(labels)-1]
	if len(last) < 2 || last[0] < 'a' || last[0] > 'z' {
		return false
	}
	switch last {
	case "localhost", "local", "internal", "invalid", "onion", "arpa":
		return false
	}
	return true
}

func XHTTPPath(short string) string { return "/" + short + "/" }

func XHTTPLink(id, domain, short, label string) string {
	q := url.Values{"type": {"xhttp"}, "encryption": {"none"}, "security": {"tls"}, "sni": {domain}, "host": {domain}, "alpn": {"h2"}, "path": {XHTTPPath(short)}, "mode": {"packet-up"}}
	return (&url.URL{Scheme: "vless", User: url.User(id), Host: net.JoinHostPort(domain, "443"), RawQuery: q.Encode(), Fragment: label}).String()
}

// Only Caddy publishes a port. Backend traffic stays on the node's private
// bridge. The probe shares Caddy's network namespace and verifies the real
// certificate and hostname while avoiding dependence on provider hairpin NAT.
func XHTTPConfigs(domain, short, probe string, clients []string) ([]byte, []byte, error) {
	if !ValidDomain(domain) || !shortID.MatchString(short) {
		return nil, nil, errors.New("invalid XHTTP site parameters")
	}
	users := make([]object, 0, len(clients)+1)
	for _, id := range clients {
		users = append(users, object{"id": id})
	}
	users = append(users, object{"id": probe})
	settings := object{"host": domain, "path": XHTTPPath(short), "mode": "packet-up"}
	inbound := object{"listen": "0.0.0.0", "port": 8081, "protocol": "vless", "settings": object{"clients": users, "decryption": "none"}, "streamSettings": object{"network": "xhttp", "security": "none", "xhttpSettings": settings}}
	server := serverConfig(inbound)
	outbound := object{"protocol": "vless", "settings": object{"vnext": []object{{"address": "127.0.0.1", "port": 8443, "users": []object{{"id": probe, "encryption": "none"}}}}}, "streamSettings": object{"network": "xhttp", "security": "tls", "tlsSettings": object{"serverName": domain, "alpn": []string{"h2"}}, "xhttpSettings": settings}}
	a, err := json.Marshal(server)
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(probeConfig(outbound))
	return a, b, err
}
