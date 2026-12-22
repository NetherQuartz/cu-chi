package xray

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"slices"
	"testing"
)

func TestServerStats(t *testing.T) {
	k := Generate()
	id := ClientID([]byte(k.Private), "device")
	probe := ClientID([]byte(k.Private), "probe")
	label := StatsLabel(id)
	if _, err := hex.DecodeString(label); err != nil || len(label) != 32 || label == StatsLabel(probe) {
		t.Fatal("expected a distinct 128-bit counter label")
	}
	for _, transport := range []string{"xhttp", "reality"} {
		t.Run(transport, func(t *testing.T) {
			const domain = "site.example"
			var server, client []byte
			var err error
			if transport == "xhttp" {
				server, client, err = XHTTPConfigs(domain, k.Short, probe, []string{id})
			} else {
				server, client, err = Configs(k, domain, probe, []string{id})
			}
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Log struct{ Access string }
				API struct {
					Listen   string
					Services []string
				}
				Stats    object
				Policy   struct{ Levels map[string]map[string]bool }
				Inbounds []struct {
					Settings struct {
						Clients []struct{ ID, Email, Flow string }
					}
				}
			}
			if err := json.Unmarshal(server, &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.API.Listen != "127.0.0.1:10085" || !slices.Equal(cfg.API.Services, []string{"StatsService"}) || len(cfg.Inbounds) != 1 {
				t.Fatal("only the loopback stats service should be enabled")
			}
			level := cfg.Policy.Levels["0"]
			if cfg.Log.Access != "none" || cfg.Stats == nil || !level["statsUserUplink"] || !level["statsUserDownlink"] || level["statsUserOnline"] {
				t.Fatal("missing traffic counters or unsafe address tracking")
			}
			users := cfg.Inbounds[0].Settings.Clients
			if len(users) != 2 || users[0].ID != id || users[0].Email != label || users[1].ID != probe || users[1].Email != "" {
				t.Fatal("only real devices should have counter labels")
			}
			if users[0].Flow != users[1].Flow || (users[0].Flow == "xtls-rprx-vision") != (transport == "reality") {
				t.Fatal("flow mismatch")
			}
			if bytes.Contains(client, []byte(label)) || bytes.Contains(client, []byte("StatsService")) {
				t.Fatal("probe received server stats settings")
			}
		})
	}
}
