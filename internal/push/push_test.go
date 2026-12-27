package push

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	webpush "github.com/SherClockHolmes/webpush-go"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func subscription() webpush.Subscription {
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	return webpush.Subscription{Endpoint: "https://fcm.googleapis.com/fcm/send/opaque", Keys: webpush.Keys{P256dh: base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), Auth: base64.RawURLEncoding.EncodeToString(make([]byte, 16))}}
}
func TestSubscriptionSSRFValidation(t *testing.T) {
	s := subscription()
	if Validate(s) != nil {
		t.Fatal("valid rejected")
	}
	for _, endpoint := range []string{"http://fcm.googleapis.com/fcm/send/a", "https://fcm.googleapis.com.evil.example/a", "https://127.0.0.1/a", "https://user:secret@fcm.googleapis.com/a", "https://fcm.googleapis.com:444/a", "https://push.apple.com.evil.example/a", "https://fcm.googleapis.com/a#fragment", "https://evil.example/a", "https://fcm.googleapis.com./a"} {
		s.Endpoint = endpoint
		if Validate(s) == nil {
			t.Fatal("unsafe endpoint accepted", endpoint)
		}
	}
	s = subscription()
	s.Keys.P256dh = base64.RawURLEncoding.EncodeToString(make([]byte, 65))
	if Validate(s) == nil {
		t.Fatal("invalid curve point accepted")
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "fc00::1", "::ffff:127.0.0.1", "100.64.0.1", "198.18.0.1", "64:ff9b::7f00:1", "2001:db8::1"} {
		if publicIP(net.ParseIP(ip)) {
			t.Fatal("private/reserved accepted", ip)
		}
	}
	if !publicIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("public denied")
	}
	if Client().CheckRedirect(nil, nil) == nil {
		t.Fatal("redirect allowed")
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestEncryptedUrgentDelivery(t *testing.T) {
	priv, pub, _ := webpush.GenerateVAPIDKeys()
	s := subscription()
	called := false
	c := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		called = true
		if r.Header.Get("Urgency") != "high" || r.Header.Get("TTL") != "60" || r.Header.Get("Authorization") == "" {
			t.Fatal("push headers")
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "Критично") || strings.Contains(string(b), "Подробности") {
			t.Fatal("unencrypted payload")
		}
		return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})}
	code, err := Send(context.Background(), c, s, priv, pub, "https://portal.example", "11111111-1111-1111-1111-111111111111", "outage", "critical", 60)
	if err != nil || code != 201 || !called {
		t.Fatal(code, err)
	}
}

func TestOperationPayloadContext(t *testing.T) {
	details := Context{ActorNames: "alice\nbob", ServerName: "Replacement"}
	p := string(Payload("id", "job_failed", "warning", details))
	if !strings.Contains(p, "alice bob") || !strings.Contains(p, "Replacement") {
		t.Fatal("missing operation context", p)
	}
	p = string(Payload("id", "reminder", "warning", details))
	if strings.Contains(p, "alice") || strings.Contains(p, "Replacement") {
		t.Fatal("operation context exposed in ordinary notice", p)
	}
	if len([]rune(pushLabel(strings.Repeat("я", 500), 100))) != 101 {
		t.Fatal("label limit")
	}
}

func TestXrayAvailabilityPayload(t *testing.T) {
	p := string(Payload("id", "xray_available", "info", Context{ServerName: "Test VPS", ActorNames: "private actor"}))
	for _, want := range []string{"Доступен новый Xray-сервер", "Test VPS", "Обновите подписку", "xray_available"} {
		if !strings.Contains(p, want) {
			t.Fatalf("missing %q in payload", want)
		}
	}
	if strings.Contains(p, "private actor") {
		t.Fatal("unexpected actor in family announcement")
	}
}

func TestAdministratorIncidentAndOperationMessages(t *testing.T) {
	for _, tc := range []struct{ kind, operation, phrase string }{
		{"host_offline", "", "Три проверки"},
		{"host_offline", "net_ssh_only", "отвечает по HTTPS"},
		{"host_offline", "net_dns", "DNS"},
		{"host_offline", "net_network", "контрольного сайта"},
		{"host_offline", "net_unreachable", "SSH и HTTPS"},
		{"host_offline", "net_site", "проверку HTTPS"},
		{"host_offline", "net_server", "ресурсы VPS"},
		{"host_offline", "net_unknown", "неизвестна"},
		{"host_offline", "host_key_mismatch", "отпечаток"},
		{"host_offline", "credentials_unavailable", "Данные для входа"},
		{"host_recovered", "", "восстановлена"},
		{"job_failed", "check", "проверить SSH"},
		{"job_failed", "sync", "конфигурации AWG"},
		{"job_failed", "deploy", "развернуть AmneziaWG"},
		{"job_failed", "host_key_mismatch", "отпечаток"},
		{"job_failed", "gateway", "домашнем шлюзе"},
	} {
		payload := string(Payload("id", tc.kind, "warning", Context{ActorNames: "test-owner", ServerName: "Test VPS", Operation: tc.operation}))
		if !strings.Contains(payload, "Test VPS") || !strings.Contains(payload, tc.phrase) || strings.Contains(payload, "test-owner") != (tc.kind == "job_failed") {
			t.Fatalf("wrong admin message %q", payload)
		}
	}
}

func TestWarpIncidentPayloads(t *testing.T) {
	for _, tc := range []struct{ kind, operation, protocol, phrase string }{
		{"warp_reconnect_failed", "warp_awg", "AmneziaWG", "Проверьте доступ"},
		{"warp_reconnect_failed", "warp_xhttp", "Xray", "Проверьте доступ"},
		{"warp_offline", "warp_xhttp_partial", "Xray", "независимых сервиса"},
		{"warp_offline", "warp_xhttp_failed", "Xray", "После переподключения"},
		{"outage", "warp_awg_failed", "AmneziaWG", "После переподключения"},
		{"warp_offline", "warp_xhttp", "Xray", "XHTTP не подтвердил"},
		{"warp_offline", "warp_xhttp_off", "Xray", "XHTTP прошёл без WARP"},
		{"warp_offline", "warp_xhttp_check", "Xray", "выполнить проверку выхода XHTTP"},
		{"warp_recovered", "warp_xhttp", "Xray", "Проверка XHTTP снова"},
		{"outage", "warp_awg", "AmneziaWG", "работу туннеля"},
		{"recovery", "warp_awg", "AmneziaWG", "Проверка туннеля снова"},
	} {
		payload := string(Payload("id", tc.kind, "warning", Context{
			ServerName: "Test\nVPS", ActorNames: "private actor", Operation: tc.operation,
		}))
		for _, want := range []string{"Test VPS", "WARP", tc.protocol, tc.phrase} {
			if !strings.Contains(payload, want) {
				t.Fatalf("missing %q in %s", want, payload)
			}
		}
		if strings.Contains(payload, "private actor") || strings.Contains(payload, tc.operation) {
			t.Fatalf("internal context exposed in %s", payload)
		}
	}
	// Ordinary AWG notices must not acquire an administrator's labels.
	for _, kind := range []string{"outage", "recovery"} {
		payload := string(Payload("id", kind, "info", Context{ServerName: "Private VPS"}))
		if strings.Contains(payload, "WARP") || strings.Contains(payload, "Private VPS") {
			t.Fatalf("private server context in ordinary notice: %s", payload)
		}
	}
}
