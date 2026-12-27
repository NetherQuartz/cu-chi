package xray

import (
	"net"

	"github.com/NetherQuartz/cu-chi/internal/egress"
)

// XHTTPWarpConfigs changes only the server exit. Existing clients and the
// deployment probe use the same credentials, transport and TLS verification.
func XHTTPWarpConfigs(domain, short, probe string, clients []string, warp egress.Config) ([]byte, []byte, error) {
	return xhttpConfigs(domain, short, probe, clients, func(server object) error {
		return configureWarp(server, warp)
	})
}

func configureWarp(server object, profile egress.Config) error {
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

	// Race the resolvers inside WARP. ForceIPv4 sends the resolved address
	// to WireGuard, avoiding a second (sequential) lookup for the same name.
	// Keep the tunnel stack on the same DNS set, without system fallback.
	resolvers := []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"}
	server["dns"] = object{
		"servers": resolvers, "enableParallelQuery": true,
		"queryStrategy": "UseIPv4", "tag": "warp-dns",
	}
	server["outbounds"] = []object{
		// Xray uses the first outbound for unmatched destinations.
		{"protocol": "blackhole", "tag": "deny"},
		{"protocol": "wireguard", "tag": "warp", "targetStrategy": "ForceIPv4", "settings": object{
			"noKernelTun": true, "mtu": 1280, "address": []string{profile.Address},
			"secretKey": secret, "peers": []object{peer}, "remoteDNS": resolvers,
		}},
	}
	server["routing"] = object{
		"domainStrategy": "IPOnDemand",
		"rules": []object{
			{"type": "field", "inboundTag": []string{"warp-dns"}, "outboundTag": "warp"},
			{"type": "field", "ip": []string{"geoip:private", "::/0"}, "outboundTag": "deny"},
			{"type": "field", "ip": []string{"0.0.0.0/0"}, "outboundTag": "warp"},
		},
	}
	return nil
}
