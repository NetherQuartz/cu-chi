package gateway

import (
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/awg"
)

func TestUplinkDialectAndNoHooks(t *testing.T) {
	profile := awg.NewSettings().Client(awg.NewKeys(), "10.66.0.2", "vpn.example", 51820, "")
	if !strings.Contains(profile, "\nDNS = 1.1.1.1, 8.8.8.8, 1.0.0.1\n") {
		t.Fatal("AWG client must have independent DNS providers")
	}
	u, err := ParseUplink(profile)
	if err != nil {
		t.Fatal(err)
	}
	if u.Address != "10.66.0.2/32" || strings.Contains(u.Config, "DNS =") || strings.Contains(u.Config, "::/0") {
		t.Fatal("unexpected runtime configuration")
	}
	old := strings.Replace(profile, awg.ClientDNS, "1.1.1.1, 1.0.0.1", 1)
	if original, err := ParseUplink(old); err != nil || original != u {
		t.Fatal("legacy AWG uplink changed")
	}
	for name, value := range map[string]string{
		"unrecognized DNS":   strings.Replace(profile, awg.ClientDNS, "192.0.2.1", 1),
		"hook":               strings.Replace(profile, "[Peer]", "PostUp = touch /tmp/unsafe\n[Peer]", 1),
		"duplicate":          profile + "\n[Peer]\nPublicKey = invalid\n",
		"wrong network":      strings.Replace(profile, "10.66.0.2/32", "192.168.0.1/24", 1),
		"route override":     strings.Replace(profile, "MTU = 1280", "MTU = 1280\nTable = main", 1),
		"endpoint injection": strings.Replace(profile, "vpn.example:51820", "$(id):51820", 1),
		"unknown":            strings.Replace(profile, "Jc = 4", "X = 4", 1),
		"old dialect":        strings.Replace(profile, "RandomTrailers = 1\n", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseUplink(value); err == nil {
				t.Fatal("unsafe profile accepted")
			}
		})
	}
}
func TestLANIdentityAndOverlap(t *testing.T) {
	lan, err := NewLAN("192.168.50.10", "192.168.50.1", "192.168.50.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(lan.RouterConfig, "\nJc =") || !strings.Contains(lan.ServerConfig, "10.77.0.2/32, 192.168.50.0/24") || !strings.Contains(lan.RouterConfig, "192.168.50.10:51820") {
		t.Fatal("invalid standard WG configuration")
	}
	if !strings.Contains(lan.RouterConfig, "\nDNS = 1.1.1.1, 8.8.8.8, 1.0.0.1\n") || lan.RouterProfile() != lan.RouterConfig {
		t.Fatal("Keenetic client must have independent DNS providers")
	}
	legacy := lan
	legacy.RouterConfig = strings.Replace(lan.RouterConfig, awg.ClientDNS, "1.1.1.1, 1.0.0.1", 1)
	if legacy.RouterProfile() != lan.RouterConfig {
		t.Fatal("legacy LAN identity must be preserved while refreshing DNS")
	}
	for _, c := range []string{"0.0.0.0/0", "10.66.0.0/16", "10.77.0.0/24", "192.168.50.2/24", "192.168.0.0/15", "::/0", "192.168.0.0/24;id"} {
		if _, err := NewLAN("192.168.50.10", "192.168.50.1", c); err == nil {
			t.Fatalf("accepted %q", c)
		}
	}
	if _, err := NewLAN("203.0.113.10", "192.168.50.1", ""); err == nil {
		t.Fatal("public VM accepted")
	}
}
