package xray

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestGatewayConfig(t *testing.T) {
	k := Generate()
	id := ClientID([]byte(k.Private), "fixture")
	for _, p := range []GatewayProfile{
		{Transport: "xhttp", Host: "site.example", ID: id, Short: k.Short},
		{Transport: "reality", Host: "192.0.2.10", ID: id, Short: k.Short, SNI: "site.example", Public: k.Public},
	} {
		raw, _ := json.Marshal(p)
		rendered, err := GatewayConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			Inbounds []struct {
				Protocol string
				Settings struct {
					Name string
					MTU  int
				}
			}
			Outbounds []struct{ Protocol string }
		}
		if json.Unmarshal(rendered, &cfg) != nil || len(cfg.Inbounds) != 1 || len(cfg.Outbounds) != 1 ||
			cfg.Inbounds[0].Protocol != "tun" || cfg.Inbounds[0].Settings.Name != "xray0" || cfg.Inbounds[0].Settings.MTU != 1280 ||
			cfg.Outbounds[0].Protocol != "vless" || bytes.Contains(rendered, []byte("allowInsecure")) || bytes.Contains(rendered, []byte("freedom")) {
			t.Fatal("gateway requires one TUN and a single authenticated proxy")
		}
		for _, invalid := range [][]byte{
			append(raw, '{', '}'),
			bytes.Replace(raw, []byte(`}`), []byte(`,"outbounds":[{"protocol":"freedom"}]}`), 1),
			bytes.Replace(raw, []byte(p.Host), []byte("https://invalid"), 1),
			bytes.Replace(raw, []byte(p.Short), []byte("bad"), 1),
			bytes.Replace(raw, []byte(p.ID), []byte("bad"), 1),
			bytes.Replace(raw, []byte(p.Transport), []byte("other"), 1),
		} {
			if _, err := GatewayConfig(invalid); err == nil {
				t.Fatal("invalid gateway descriptor accepted")
			}
		}
	}
}
