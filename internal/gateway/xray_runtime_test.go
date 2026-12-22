package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/xray"
)

// Simulate a private TLS site with a short-lived root trusted only in this test.
// Expose the backend on port 443 in the test network and allow traffic to the
// fixture's private IP. The production server always denies private targets.
func xrayFixtures(t *testing.T, write func(string, string), target, roots string) (string, string) {
	t.Helper()
	const site = "gateway-site.example.org"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{site},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	write("site.pem", certificate)
	write("trusted.pem", roots+"\n"+certificate)
	write("site.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})))
	type object = map[string]any
	prepare := func(name string, config []byte, profile xray.GatewayProfile) string {
		t.Helper()
		var server object
		if err := json.Unmarshal(config, &server); err != nil {
			t.Fatal(err)
		}
		delete(server, "routing")
		exit := server["outbounds"].([]any)[0].(object)
		exit["settings"] = object{"finalRules": []object{{"action": "allow", "ip": []string{target, "1.1.1.1"}}}}
		in := server["inbounds"].([]any)[0].(object)
		in["port"] = 443
		if profile.Transport == "xhttp" {
			stream := in["streamSettings"].(object)
			stream["security"] = "tls"
			stream["tlsSettings"] = object{"alpn": []string{"h2"}, "certificates": []object{{"certificateFile": "/config/site.pem", "keyFile": "/config/site.key"}}}
		}
		raw, err := json.Marshal(server)
		if err != nil {
			t.Fatal(err)
		}
		write(name+".json", string(raw))
		client, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		return string(client)
	}
	k := xray.Generate()
	id := xray.ClientID([]byte(k.Private), "fixture")
	cfg, _, err := xray.XHTTPConfigs(site, k.Short, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	http := prepare("xhttp", cfg, xray.GatewayProfile{ID: id, Transport: "xhttp", Host: site, Short: k.Short})
	cfg, _, err = xray.Configs(k, site, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	reality := prepare("reality", cfg, xray.GatewayProfile{ID: id, Transport: "reality", Host: "gateway-reality.example.org", SNI: site, Public: k.Public, Short: k.Short})
	return http, reality
}
