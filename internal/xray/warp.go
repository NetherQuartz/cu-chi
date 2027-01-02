package xray

import (
	"net"

	"github.com/NetherQuartz/cu-chi/internal/egress"
)

// XHTTPWarpConfigs changes only the server exit. Existing clients and the
// deployment probe use the same credentials, transport and TLS verification.
func XHTTPWarpConfigs(domain, short, probe string, clients []string, warp egress.Config) ([]byte, []byte, error) {
	return xhttpConfigs(domain, short, probe, clients, func(server object) error {
		return configureWireGuard(server, warp)
	})
}

func RealityOutboundConfigs(k Identity, sni, probe string, clients []string, profile egress.Config) ([]byte, []byte, error) {
	if profile.OutboundIP == "" {
		return nil, nil, egress.ErrConfig
	}
	return realityConfigs(k, sni, probe, clients, func(server object) error {
		return configureWireGuard(server, profile)
	})
}

func configureWireGuard(server object, profile egress.Config) error {
	secret, public, endpoint, err := profile.WireGuardPeer()
	if err != nil {
		return err
	}
	// The tunnel carries the routing resolver itself. Its peer must be
	// reachable without DNS or the first lookup would wait on the tunnel.
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return egress.ErrConfig
	}
	if host == "engage.cloudflareclient.com" {
		host = "162.159.192.1"
	}
	peer := object{
		"publicKey": public, "endpoint": net.JoinHostPort(host, port),
		"allowedIPs": []string{"0.0.0.0/0"}, "keepAlive": 25,
	}

	// Use different tags so the WARP-only reconnect validator always rejects
	// managed exits, even if a stale worker tries to run against one.
	tag := "warp"
	if profile.OutboundIP != "" {
		tag = "outbound"
	}
	// Race the resolvers inside the tunnel. ForceIPv4 sends the resolved address
	// to WireGuard, avoiding a second (sequential) lookup for the same name.
	// Keep the tunnel stack on the same DNS set, without system fallback.
	resolvers := []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"}
	server["dns"] = object{
		"servers": resolvers, "enableParallelQuery": true,
		"queryStrategy": "UseIPv4", "tag": tag + "-dns",
	}
	server["outbounds"] = []object{
		// Xray uses the first outbound for unmatched destinations.
		{"protocol": "blackhole", "tag": "deny"},
		{"protocol": "wireguard", "tag": tag, "targetStrategy": "ForceIPv4", "settings": object{
			"noKernelTun": true, "mtu": 1280, "address": []string{profile.Address},
			"secretKey": secret, "peers": []object{peer}, "remoteDNS": resolvers,
		}},
	}
	server["routing"] = object{
		"domainStrategy": "IPOnDemand",
		"rules": []object{
			{"type": "field", "inboundTag": []string{tag + "-dns"}, "outboundTag": tag},
			{"type": "field", "ip": []string{"geoip:private", "::/0"}, "outboundTag": "deny"},
			{"type": "field", "ip": []string{"0.0.0.0/0"}, "outboundTag": tag},
		},
	}
	return nil
}
