package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/egress"
)

func warpProfile(t *testing.T, local, remote awg.Keys) egress.Config {
	t.Helper()
	raw := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = engage.cloudflareclient.com:2408\nAllowedIPs = 0.0.0.0/0, ::/0\n", local.Private, remote.Public)
	warp, err := egress.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return warp
}

func TestXHTTPWarpConfig(t *testing.T) {
	local, remote := awg.NewKeys(), awg.NewKeys()
	profile := warpProfile(t, local, remote)
	const domain = "site.example"
	k := Generate()
	id, probe := ClientID([]byte(k.Private), "device"), ClientID([]byte(k.Private), "probe")
	clients := []string{id}
	direct, directClient, err := XHTTPConfigs(domain, k.Short, probe, clients)
	if err != nil {
		t.Fatal(err)
	}
	server, client, err := XHTTPWarpConfigs(domain, k.Short, probe, clients, profile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(client, directClient) || bytes.Contains(client, []byte(local.Private)) {
		t.Fatal("server exit changed the TLS probe or disclosed its credentials")
	}
	var before, after map[string]json.RawMessage
	if json.Unmarshal(direct, &before) != nil || json.Unmarshal(server, &after) != nil {
		t.Fatal("invalid XHTTP configuration")
	}
	for _, field := range []string{"log", "api", "stats", "policy", "inbounds"} {
		if !bytes.Equal(before[field], after[field]) {
			t.Errorf("WARP changed %s", field)
		}
	}
	if !bytes.Contains(before["outbounds"], []byte("freedom")) || before["dns"] != nil {
		t.Fatal("unexpected change to direct mode")
	}
	var outbounds []struct {
		Protocol, Tag, TargetStrategy string
		Settings                      struct {
			NoKernelTun        bool
			MTU                int
			SecretKey          string
			Address, RemoteDNS []string
			Peers              []struct {
				PublicKey, Endpoint string
				KeepAlive           int
				AllowedIPs          []string
			}
		}
	}
	if json.Unmarshal(after["outbounds"], &outbounds) != nil || len(outbounds) != 2 ||
		outbounds[0].Tag != "deny" || outbounds[0].Protocol != "blackhole" ||
		outbounds[1].Tag != "warp" || outbounds[1].Protocol != "wireguard" || outbounds[1].TargetStrategy != "ForceIPv4" {
		t.Fatal("only a default deny and a WireGuard outbound are allowed")
	}
	settings := outbounds[1].Settings
	if !settings.NoKernelTun || settings.MTU != 1280 || settings.SecretKey != local.Private ||
		!reflect.DeepEqual(settings.Address, []string{profile.Address}) ||
		!reflect.DeepEqual(settings.RemoteDNS, []string{"1.1.1.1", "1.0.0.1", "8.8.8.8"}) || len(settings.Peers) != 1 {
		t.Fatal("unexpected tunnel settings")
	}
	peer := settings.Peers[0]
	if peer.Endpoint != "162.159.192.1:2408" || peer.PublicKey != remote.Public || peer.KeepAlive != 25 ||
		!reflect.DeepEqual(peer.AllowedIPs, []string{"0.0.0.0/0"}) {
		t.Fatal("unexpected WireGuard peer")
	}
	var dns struct {
		Servers             []string
		EnableParallelQuery bool
		Tag, QueryStrategy  string
	}
	if json.Unmarshal(after["dns"], &dns) != nil || dns.QueryStrategy != "UseIPv4" || dns.Tag != "warp-dns" ||
		!dns.EnableParallelQuery || !reflect.DeepEqual(dns.Servers, settings.RemoteDNS) {
		t.Fatal("a resolver outside the tunnel was configured")
	}
	var routing struct {
		DomainStrategy string
		Rules          []struct {
			InboundTag, IP []string
			OutboundTag    string
		}
	}
	if json.Unmarshal(after["routing"], &routing) != nil || routing.DomainStrategy != "IPOnDemand" || len(routing.Rules) != 3 {
		t.Fatal("invalid routing")
	}
	r := routing.Rules
	if r[0].OutboundTag != "warp" || !reflect.DeepEqual(r[0].InboundTag, []string{dns.Tag}) ||
		r[1].OutboundTag != "deny" || !reflect.DeepEqual(r[1].IP, []string{"geoip:private", "::/0"}) ||
		r[2].OutboundTag != "warp" || !reflect.DeepEqual(r[2].IP, []string{"0.0.0.0/0"}) {
		t.Fatal("incorrect routing priority")
	}
	profile.WireGuard = strings.Replace(profile.WireGuard, "engage.cloudflareclient.com:2408", "162.159.193.5:500", 1)
	server, _, err = XHTTPWarpConfigs(domain, k.Short, probe, clients, profile)
	if err != nil || !bytes.Contains(server, []byte("162.159.193.5:500")) {
		t.Fatal("explicit peer address changed")
	}
	if s, c, e := XHTTPWarpConfigs(domain, k.Short, probe, clients, egress.Config{}); e != egress.ErrConfig || s != nil || c != nil {
		t.Fatal("invalid WARP must not fall back to direct")
	}
	if _, _, e := XHTTPWarpConfigs("http://site.example", k.Short, probe, clients, profile); e == nil {
		t.Fatal("invalid site accepted")
	}
}

func TestManagedExitRetainsTransportAndIdentity(t *testing.T) {
	k := Generate()
	local, remote := awg.NewKeys(), awg.NewKeys()
	profile, err := egress.NewOutbound(local.Private, remote.Public, "192.0.2.2", "172.30.0.9/32")
	if err != nil {
		t.Fatal(err)
	}
	users := []string{ClientID([]byte(k.Private), "device")}
	const site = "site.example"
	probe := ClientID([]byte(k.Private), "probe")
	for _, transport := range []string{"xhttp", "reality"} {
		t.Run(transport, func(t *testing.T) {
			var direct, original, server, client []byte
			var err error
			if transport == "xhttp" {
				direct, original, err = XHTTPConfigs(site, k.Short, probe, users)
				if err != nil {
					t.Fatal(err)
				}
				server, client, err = XHTTPWarpConfigs(site, k.Short, probe, users, profile)
			} else {
				direct, original, err = Configs(k, site, probe, users)
				if err != nil {
					t.Fatal(err)
				}
				server, client, err = RealityOutboundConfigs(k, site, probe, users, profile)
			}
			if err != nil {
				t.Fatal(err)
			}
			var before, after map[string]json.RawMessage
			if json.Unmarshal(direct, &before) != nil || json.Unmarshal(server, &after) != nil ||
				!bytes.Equal(before["inbounds"], after["inbounds"]) || !bytes.Equal(client, original) {
				t.Fatal("changing the exit altered inbound or client")
			}
			for _, text := range []string{"freedom", "warp", "localhost"} {
				if bytes.Contains(server, []byte(`"`+text+`"`)) {
					t.Fatal("unwanted route", text)
				}
			}
			for _, text := range []string{`"endpoint":"192.0.2.2:51820"`, `"tag":"outbound-dns"`, `"protocol":"blackhole"`, `"targetStrategy":"ForceIPv4"`, `"address":["172.30.0.9/32"]`, `"outboundTag":"outbound"`, `"ip":["geoip:private","::/0"]`, `"protocol":"wireguard"`} {
				if !bytes.Contains(server, []byte(text)) {
					t.Error("missing managed configuration", text)
				}
			}
		})
	}
}
