package xray

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
)

// GatewayProfile contains only the client credentials for one node. Never
// accept a complete Xray configuration, routing rules or local listeners.
type GatewayProfile struct {
	Transport string `json:"transport"`
	Host      string `json:"host"`
	ID        string `json:"id"`
	Short     string `json:"short"`
	SNI       string `json:"sni,omitempty"`
	Public    string `json:"public,omitempty"`
}

var clientUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

func GatewayConfig(data []byte) ([]byte, error) {
	var p GatewayProfile
	invalid := errors.New("invalid Xray gateway profile")
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if len(data) > 4096 || d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF ||
		!clientUUID.MatchString(p.ID) || !shortID.MatchString(p.Short) {
		return nil, invalid
	}
	var outbound object
	switch p.Transport {
	case "xhttp":
		if !ValidDomain(p.Host) || p.Public != "" || p.SNI != "" {
			return nil, invalid
		}
		outbound = xhttpOutbound(p.Host, 443, p.ID, p.Host, p.Short)
		// Use the same image CA store as the gateway's HTTPS health check.
		outbound["streamSettings"].(object)["tlsSettings"].(object)["useSystemCA"] = true
	case "reality":
		ip, _ := netip.ParseAddr(p.Host)
		key, err := base64.RawURLEncoding.DecodeString(p.Public)
		if !(ip.Is4() || ValidDomain(p.Host)) || !ValidDomain(p.SNI) || err != nil || len(key) != 32 {
			return nil, invalid
		}
		outbound = realityOutbound(p.Host, 443, p.ID, p.SNI, p.Public, p.Short)
	default:
		return nil, invalid
	}
	// The entrypoint installs per-interface routes in this container's namespace.
	// No auto routes, direct outbound, local proxy or system resolver changes.
	return json.Marshal(object{
		"log":       object{"loglevel": "none", "access": "none"},
		"inbounds":  []object{{"protocol": "tun", "settings": object{"name": "xray0", "mtu": 1280}}},
		"outbounds": []object{outbound},
	})
}

func realityOutbound(host string, port int, id, sni, public, short string) object {
	user := object{"id": id, "encryption": "none", "flow": "xtls-rprx-vision"}
	stream := object{"network": "raw", "security": "reality", "realitySettings": object{
		"serverName": sni, "fingerprint": "chrome", "password": public, "shortId": short,
	}}
	return vlessOutbound(host, port, user, stream)
}

func xhttpOutbound(host string, port int, id, domain, short string) object {
	user := object{"id": id, "encryption": "none"}
	stream := object{"network": "xhttp", "security": "tls",
		"tlsSettings":   object{"serverName": domain, "alpn": []string{"h2"}},
		"xhttpSettings": object{"host": domain, "path": XHTTPPath(short), "mode": "packet-up"},
	}
	return vlessOutbound(host, port, user, stream)
}

func vlessOutbound(host string, port int, user, stream object) object {
	return object{"protocol": "vless", "streamSettings": stream, "settings": object{
		"vnext": []object{{"address": host, "port": port, "users": []object{user}}},
	}}
}
