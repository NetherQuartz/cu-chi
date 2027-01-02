package egress

import (
	"github.com/NetherQuartz/cu-chi/internal/awg"
	"strings"
	"testing"
)

func TestParseRestrictedProfile(t *testing.T) {
	key, peer := awg.NewKeys(), awg.NewKeys()
	raw := "[Interface]\nPrivateKey = " + key.Private + "\nAddress = 172.16.0.2/32, 2606:4700:110:1234::2/128\nDNS = 1.1.1.1\nMTU = 1280\n[Peer]\nPublicKey = " + peer.Public + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = engage.cloudflareclient.com:2408\n"
	c, err := Parse(raw)
	if err != nil || c.Address != "172.16.0.2/32" {
		t.Fatal("valid registration rejected", err)
	}
	if strings.Contains(c.WireGuard, "::/0") || strings.Contains(c.WireGuard, "DNS") || !strings.Contains(c.WireGuard, "PersistentKeepalive = 25") {
		t.Fatal("unsafe normalization")
	}
	private, public, endpoint, err := c.WireGuardPeer()
	if err != nil || private != key.Private || public != peer.Public || endpoint != "engage.cloudflareclient.com:2408" {
		t.Fatal("normalized peer fields changed")
	}
	for _, invalid := range []Config{
		{},
		{WireGuard: c.WireGuard, Address: "172.16.0.2/24"},
		{WireGuard: strings.Replace(c.WireGuard, "engage.cloudflareclient.com", "localhost", 1), Address: c.Address},
		{WireGuard: c.WireGuard + "PostUp = something\n", Address: c.Address},
		{WireGuard: c.WireGuard + strings.Repeat("#", 8192), Address: c.Address},
	} {
		private, public, endpoint, err = invalid.WireGuardPeer()
		if err != ErrConfig || private != "" || public != "" || endpoint != "" {
			t.Fatal("invalid configuration produced peer credentials")
		}
	}
	for name, bad := range map[string]string{
		"hook":             strings.Replace(raw, "[Peer]", "PostUp = echo secret\n[Peer]", 1),
		"duplicate":        raw + "[Peer]\n",
		"duplicate_field":  raw + "Endpoint = engage.cloudflareclient.com:2408\n",
		"private_endpoint": strings.Replace(raw, "engage.cloudflareclient.com", "127.0.0.1", 1),
		"public_endpoint":  strings.Replace(raw, "engage.cloudflareclient.com", "example.com", 1),
		"shell":            strings.Replace(raw, ":2408", ":2408;echo secret", 1),
		"address":          strings.Replace(raw, "172.16.0.2/32", "10.66.0.2/32", 1),
		"wide_address":     strings.Replace(raw, "172.16.0.2/32", "172.16.0.2/12", 1),
		"route":            strings.Replace(raw, "0.0.0.0/0, ::/0", "10.0.0.0/8", 1),
		"key":              strings.Replace(raw, key.Private, "secret", 1),
		"oversize":         raw + strings.Repeat("#", 8192),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(bad); err != ErrConfig {
				t.Fatal("accepted invalid profile or exposed nonconstant error")
			}
		})
	}
}

func TestManagedExitIsDistinctFromWARP(t *testing.T) {
	local, remote := awg.NewKeys(), awg.NewKeys()
	const ip = "203.0.113.15"
	cfg, err := NewOutbound(local.Private, remote.Public, ip, "172.30.0.2")
	if err != nil || cfg.Address != "172.30.0.2/32" || cfg.OutboundIP != ip {
		t.Fatal("managed exit configuration rejected")
	}
	priv, pub, peer, err := cfg.WireGuardPeer()
	if err != nil || priv != local.Private || pub != remote.Public || peer != ip+":51820" {
		t.Fatal("managed peer was not preserved")
	}
	if _, err := Parse(strings.Replace(cfg.WireGuard, "[Interface]", "[Interface]\nAddress = "+cfg.Address, 1)); err == nil {
		t.Fatal("WARP parser accepted an arbitrary managed exit")
	}
	for _, bad := range []string{"", "localhost", "10.1.1.1", "127.0.0.1", "100.64.0.20", "0.0.0.0", "169.254.169.254", "::ffff:192.0.2.1", "192.0.2.1:51820", "203.0.113.1\nPostUp = x"} {
		if _, err := NewOutbound(local.Private, remote.Public, bad, cfg.Address); err == nil {
			t.Error("unsafe endpoint accepted", bad)
		}
	}
	for _, bad := range []string{"172.31.0.2", "172.30.0.3/24", "172.30.0.1", "172.30.0.0", "172.30.255.255", "172.30.0.2/32\nDNS = evil"} {
		if _, err := NewOutbound(local.Private, remote.Public, ip, bad); err == nil {
			t.Error("unexpected address accepted", bad)
		}
	}
	for _, bad := range []string{"", local.Private + "\nPostUp = x", local.Private + "\n", strings.Repeat("A", 43) + "="} {
		if _, err := NewOutbound(bad, remote.Public, ip, cfg.Address); err == nil {
			t.Error("unexpected key accepted")
		}
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.OutboundIP = "" },
		func(c *Config) { c.OutboundIP = "203.0.113.16" },
		func(c *Config) { c.WireGuard = strings.Replace(c.WireGuard, ":51820", ":53", 1) },
		func(c *Config) { c.WireGuard += "PostUp = x\n" },
	} {
		mutated := cfg
		change(&mutated)
		if _, _, _, err := mutated.WireGuardPeer(); err == nil {
			t.Error("altered managed profile accepted")
		}
	}
}
