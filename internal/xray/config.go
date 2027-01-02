// Package xray renders the server, synthetic client, and device import link
// for REALITY and hosted XHTTP sites.
package xray

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
)

const Image = "ghcr.io/xtls/xray-core@sha256:9812e382e229e9ed63fd179bf1a4e3fe244c12ff3ae4fd8128745d79c87575ab" // v26.11.9

// StatsAddress is reachable only inside the Xray container's network namespace.
const StatsAddress = "127.0.0.1:10085"

type Identity struct{ Private, Public, Short string }

func Generate() Identity {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	var short [8]byte
	rand.Read(short[:])
	return Identity{base64.RawURLEncoding.EncodeToString(k.Bytes()), base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), hex.EncodeToString(short[:])}
}
func ClientID(seed []byte, server string) string {
	m := hmac.New(sha256.New, seed)
	m.Write([]byte("xray-vless:" + server))
	b := m.Sum(nil)
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
func Link(id, host, sni, pub, short, label string) string {
	q := url.Values{"encryption": {"none"}, "security": {"reality"}, "type": {"tcp"}, "flow": {"xtls-rprx-vision"}, "sni": {sni}, "fp": {"chrome"}, "pbk": {pub}, "sid": {short}}
	return (&url.URL{Scheme: "vless", User: url.User(id), Host: net.JoinHostPort(host, "443"), RawQuery: q.Encode(), Fragment: label}).String()
}

type object = map[string]any

// StatsLabel keeps VLESS credentials out of counter names. Client IDs already
// differ per device and server, so these labels are scoped to one deployment.
func StatsLabel(clientID string) string {
	sum := sha256.Sum256([]byte("cu-chi:xray:stats:" + clientID))
	return hex.EncodeToString(sum[:16])
}

func serverUsers(clients []string, probe, flow string) []object {
	users := make([]object, 0, len(clients)+1)
	for _, id := range clients {
		users = append(users, object{"id": id, "email": StatsLabel(id)})
	}
	// Xray counts only clients with an email label. Never count the health probe.
	users = append(users, object{"id": probe})
	if flow != "" {
		for _, user := range users {
			user["flow"] = flow
		}
	}
	return users
}

func Configs(k Identity, sni, probe string, clients []string) ([]byte, []byte, error) {
	return realityConfigs(k, sni, probe, clients, nil)
}

func realityConfigs(k Identity, sni, probe string, clients []string, setExit func(object) error) ([]byte, []byte, error) {
	users := serverUsers(clients, probe, "xtls-rprx-vision")
	transport := func(reality object) object {
		return object{"network": "raw", "security": "reality", "realitySettings": reality}
	}
	inbound := object{"listen": "0.0.0.0", "port": 8443, "protocol": "vless", "settings": object{"clients": users, "decryption": "none"}, "streamSettings": transport(object{"target": net.JoinHostPort(sni, "443"), "serverNames": []string{sni}, "privateKey": k.Private, "shortIds": []string{k.Short}})}
	server := serverConfig(inbound)
	if setExit != nil {
		if err := setExit(server); err != nil {
			return nil, nil, err
		}
	}
	outbound := realityOutbound("127.0.0.1", 8443, probe, sni, k.Public, k.Short)
	client := probeConfig(outbound)
	a, e := json.Marshal(server)
	if e != nil {
		return nil, nil, e
	}
	b, e := json.Marshal(client)
	return a, b, e
}

func serverConfig(inbound object) object {
	return object{
		"log":   object{"loglevel": "warning", "access": "none"},
		"api":   object{"tag": "stats", "listen": StatsAddress, "services": []string{"StatsService"}},
		"stats": object{},
		// statsUserOnline tracks source IP addresses. Only collect byte counters.
		"policy":    object{"levels": object{"0": object{"statsUserUplink": true, "statsUserDownlink": true}}},
		"inbounds":  []object{inbound},
		"outbounds": []object{{"protocol": "freedom", "settings": object{"domainStrategy": "UseIP"}}, {"tag": "deny", "protocol": "blackhole"}},
		"routing":   object{"domainStrategy": "IPOnDemand", "rules": []object{{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "deny"}}},
	}
}

func probeConfig(outbound object) object {
	return object{"inbounds": []object{{"listen": "127.0.0.1", "port": 1080, "protocol": "socks"}}, "outbounds": []object{outbound}}
}
