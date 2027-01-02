// Package push implements bounded Web Push delivery to known public push services.
package push

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	webpush "github.com/SherClockHolmes/webpush-go"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode"
)

var ErrInvalid = errors.New("invalid push subscription")

func AllowedHost(host string) bool {
	return host == "fcm.googleapis.com" || host == "updates.push.services.mozilla.com" || strings.HasSuffix(host, ".push.services.mozilla.com") || strings.HasSuffix(host, ".push.apple.com")
}
func Validate(s webpush.Subscription) error {
	u, err := url.Parse(s.Endpoint)
	if err != nil || len(s.Endpoint) > 4096 || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.Port() != "" && u.Port() != "443" || !AllowedHost(u.Hostname()) || u.Path == "" {
		return ErrInvalid
	}
	key, err := base64.RawURLEncoding.DecodeString(s.Keys.P256dh)
	if err != nil {
		return ErrInvalid
	}
	if _, err = ecdh.P256().NewPublicKey(key); err != nil {
		return ErrInvalid
	}
	auth, err := base64.RawURLEncoding.DecodeString(s.Keys.Auth)
	if err != nil || len(auth) != 16 {
		return ErrInvalid
	}
	return nil
}
func publicIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, cidr := range []string{"100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96", "2002::/16"} {
		if netip.MustParsePrefix(cidr).Contains(a) {
			return false
		}
	}
	return true
}
func Client() *http.Client {
	return &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("push redirects forbidden") }, Transport: &http.Transport{
		Proxy: nil, MaxResponseHeaderBytes: 16 << 10, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || port != "443" || !AllowedHost(host) {
				return nil, ErrInvalid
			}
			addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, ErrInvalid
			}
			for _, ip := range addresses {
				if !publicIP(ip.IP) {
					return nil, ErrInvalid
				}
			}
			for _, ip := range addresses {
				c, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip.IP.String(), port))
				if e == nil {
					return c, nil
				}
			}
			return nil, errors.New("push service unavailable")
		},
	}}
}

type Context struct{ ActorNames, ServerName, Operation string }

// The delivery query supplies only labels visible to the recipient.
// Bound labels and flatten controls; never attach credentials or diagnostics.
func pushLabel(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, value)
	runes := []rune(strings.Join(strings.Fields(value), " "))
	if len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return string(runes)
}
func Payload(id, kind, severity string, details ...Context) []byte {
	body := map[string]string{
		"outage":             "Обнаружена проблема с VPN. Подробности в личном кабинете.",
		"management":         "Не удаётся проверить сервер. Откройте панель администратора.",
		"host_offline":       "Три проверки подряд не прошли. Проверьте SSH и контейнеры в панели.",
		"host_recovered":     "Сервер снова проходит проверку мониторинга.",
		"recovery":           "Проверка VPN снова проходит успешно.",
		"awg_profile_update": "Изменились настройки AmneziaWG. Обновите профиль в личном кабинете.",
		"reminder":           "Доступен новый основной сервер. Перевыпустите и импортируйте профили устройств.",
		"test":               "Уведомления Củ Chi подключены.",
		"job_failed":         "Задание не выполнено. Проверьте журнал в панели.",
	}[kind]
	title := "Củ Chi"
	var detail Context
	if len(details) > 0 {
		detail = details[0]
	}
	awgWarp := (kind == "outage" || kind == "recovery") && (detail.Operation == "warp_awg" || detail.Operation == "warp_awg_failed")
	switch kind {
	case "warp_reconnect_failed":
		title = "Xray · Не удалось переподключить WARP"
		if detail.Operation == "warp_awg" {
			title = "AmneziaWG · Не удалось переподключить WARP"
		}
		body = "Проверьте доступ к VPS и состояние WARP в карточке сервера."
	case "warp_offline":
		title = "Xray · Сбой проверки WARP"
		switch detail.Operation {
		case "outbound_xray":
			title = "Xray · Не подтверждён выход через сервер"
			body = "Проверьте связь с выходным сервером и его адрес."
		case "outbound_xray_check":
			title = "Xray · Не удалось проверить выход"
			body = "Проверьте доступ к VPS и настройки Xray."
		case "warp_xhttp_failed":
			body = "После переподключения WARP проверка выхода в интернет снова не прошла."
		case "warp_xhttp_partial":
			body = "Cloudflare отвечает, но как минимум два независимых сервиса недоступны."
		case "warp_xhttp_off":
			body = "По ответу Cloudflare тестовый запрос XHTTP прошёл без WARP."
		case "warp_xhttp_check":
			body = "Не удалось выполнить проверку выхода XHTTP. Откройте карточку сервера."
		default:
			body = "Тестовый запрос XHTTP не подтвердил выход через WARP. Подробности в панели."
		}
	case "warp_recovered":
		title = "Xray · Выход через WARP подтверждён"
		body = "Проверка XHTTP снова проходит успешно."
		if detail.Operation == "outbound_xray" {
			title = "Xray · Выход восстановлен"
			body = "Проверка через выходной сервер снова проходит успешно."
		}
	case "outage":
		if detail.Operation == "outbound_awg" {
			title = "AmneziaWG · Не подтверждён выход через сервер"
			body = "Проверьте связь с выходным сервером и его адрес."
		}
		if awgWarp {
			title = "AmneziaWG · Сбой проверки WARP"
			body = "Не удалось подтвердить работу туннеля и выхода через WARP. Подробности в панели."
			if detail.Operation == "warp_awg_failed" {
				body = "После переподключения WARP проверка выхода в интернет снова не прошла."
			}
		}
	case "recovery":
		if detail.Operation == "outbound_awg" {
			title = "AmneziaWG · Выход восстановлен"
			body = "Проверка через выходной сервер снова проходит успешно."
		}
		if awgWarp {
			title = "AmneziaWG · Выход через WARP подтверждён"
			body = "Проверка туннеля снова проходит успешно."
		}
	case "host_offline":
		title = "Сбой проверки VPS"
		switch detail.Operation {
		case "net_ssh_only":
			body = "Сайт VPS отвечает по HTTPS. Проверьте доступ по SSH с NAS."
		case "net_dns":
			body = "Не удалось подтвердить IP сервера через DNS. Проверьте записи A и AAAA."
		case "net_network":
			body = "С NAS не прошли проверки VPS и контрольного сайта. Проверьте сеть и DNS."
		case "net_unreachable":
			body = "С NAS недоступны SSH и HTTPS. Контрольный сайт отвечает. Проверьте VPS у провайдера."
		case "net_site":
			body = "Сайт VPS не прошёл проверку HTTPS. Этап сбоя указан в истории сервера."
		case "net_server":
			body = "Проверьте ресурсы VPS и состояние контейнеров в истории сервера."
		case "net_unknown":
			body = "Причина сбоя пока неизвестна. Сравните результаты проверок с NAS в истории сервера."
		case "host_key_mismatch":
			body = "Изменился ключ SSH. Сверьте отпечаток через консоль провайдера."
		case "credentials_unavailable":
			body = "Данные для входа по SSH недоступны. Проверьте настройки доступа к серверу."
		}
	case "host_recovered":
		title = "Связь с VPS восстановлена"
	case "job_failed":
		switch detail.Operation {
		case "host_key_mismatch":
			title = "Изменился SSH-ключ хоста"
			body = "Подключение остановлено. Сверьте отпечаток через консоль провайдера."
		case "check":
			body = "Не удалось проверить SSH."
		case "outbound":
			body = "Не удалось применить настройки выходного сервера. Проверьте его карточку."
		case "deploy":
			body = "Не удалось развернуть AmneziaWG."
		case "sync":
			body = "Сервер не подтвердил изменения конфигурации AWG."
		case "gateway":
			body = "Не удалось выполнить задание на домашнем шлюзе."
		}
		if actor := pushLabel(detail.ActorNames, 100); actor != "" {
			body += " Запросили: " + actor + "."
		}
	}
	if kind == "job_failed" || kind == "management" || kind == "host_offline" || kind == "host_recovered" ||
		kind == "warp_offline" || kind == "warp_recovered" || kind == "warp_reconnect_failed" || awgWarp || detail.Operation == "outbound_awg" {
		if server := pushLabel(detail.ServerName, 60); server != "" {
			title += " · " + server
		}
	}
	if kind == "xray_available" {
		title = "Доступен новый Xray-сервер"
		if len(details) > 0 {
			if name := pushLabel(details[0].ServerName, 60); name != "" {
				title += " · " + name
			}
		}
		body = "Обновите подписку Xray в приложении или выпустите её в разделе «Устройства»."
	}
	if severity == "critical" {
		title += " · Критично"
	}
	b, _ := json.Marshal(map[string]string{"id": id, "title": title, "body": body, "kind": kind, "severity": severity})
	return b
}
func Send(ctx context.Context, client *http.Client, s webpush.Subscription, private, public, origin, id, kind, severity string, ttl int, details ...Context) (int, error) {
	if err := Validate(s); err != nil {
		return 0, err
	}
	urgency := webpush.UrgencyNormal
	if severity == "critical" {
		urgency = webpush.UrgencyHigh
	}
	resp, err := webpush.SendNotificationWithContext(ctx, Payload(id, kind, severity, details...), &s, &webpush.Options{HTTPClient: client, Subscriber: origin, VAPIDPrivateKey: private, VAPIDPublicKey: public, TTL: ttl, Urgency: urgency, Topic: strings.ReplaceAll(id, "-", "")})
	if err != nil {
		return 0, errors.New("push transport failed")
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
