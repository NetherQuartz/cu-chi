package httpapp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/NetherQuartz/cu-chi/internal/awg"
	"github.com/NetherQuartz/cu-chi/internal/cryptobox"
	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/store"
	qrcode "github.com/skip2/go-qrcode"
)

func (a *App) newOutboundKey(namespace string) store.OutboundKey {
	k := awg.NewKeys()
	return store.OutboundKey{Public: k.Public, Encrypted: a.box.Seal([]byte(k.Private), namespace)}
}

func (a *App) readEgress(w http.ResponseWriter, r *http.Request, id, proto string) (string, store.OutboundChoice, bool) {
	var exit store.OutboundChoice
	var v struct {
		Mode        string `json:"mode"`
		OutboundID  string `json:"outbound_id"`
		AcceptTerms bool   `json:"accept_terms"`
	}
	if !decode(w, r, &v) {
		return "", exit, false
	}
	if v.Mode == "outbound" {
		if !uuidRE.MatchString(v.OutboundID) || v.OutboundID == id {
			apiError(w, 400, "Выберите другой выходной сервер")
			return "", exit, false
		}
		exit.ID = v.OutboundID
		exit.Key = a.newOutboundKey(store.PeerNamespace(exit.ID, id, proto))
	} else if (v.Mode != "direct" && v.Mode != "warp") || v.Mode == "warp" && !v.AcceptTerms || v.OutboundID != "" {
		apiError(w, 400, "Выберите режим выхода и подтвердите условия WARP")
		return "", exit, false
	}
	return v.Mode, exit, true
}

func (a *App) vpnRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/admin/servers/{id}/outbound", a.auth(true, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		id := r.PathValue("id")
		if !uuidRE.MatchString(id) {
			apiError(w, 404, "Сервер не найден")
			return
		}
		if !a.vpnError(w, a.db.QueueOutbound(r.Context(), s.User, id, a.newOutboundKey("outbound:"+id))) {
			jsonResponse(w, 202, map[string]string{"status": "queued"})
		}
	}))
	mux.HandleFunc("POST /api/admin/servers/{id}/egress", a.auth(true, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		id := r.PathValue("id")
		if !uuidRE.MatchString(id) {
			apiError(w, 404, "Сервер не найден")
			return
		}
		mode, exit, ok := a.readEgress(w, r, id, "awg")
		if !ok {
			return
		}
		j, err := a.db.QueueEgressVia(r.Context(), s.User, id, mode, exit)
		if a.vpnError(w, err) {
			return
		}
		jsonResponse(w, 202, map[string]string{"job_id": j})
	}))

	mux.HandleFunc("GET /api/profiles", a.auth(false, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		v, err := a.db.Profiles(r.Context(), s.User)
		if err != nil {
			a.failure(w, err)
			return
		}
		jsonResponse(w, 200, v)
	}))
	mux.HandleFunc("GET /api/vpn", a.auth(false, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		servers, err := a.db.Servers(r.Context())
		if err != nil {
			a.failure(w, err)
			return
		}
		v := map[string]any{"available": false}
		for _, server := range servers {
			if server.Default {
				v["server_name"] = server.Name
				v["server_id"] = server.ID
				v["available"] = server.VPNState == "ready"
			}
		}
		jsonResponse(w, 200, v)
	}))
	mux.HandleFunc("POST /api/devices/{id}/profiles", a.auth(false, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		id := r.PathValue("id")
		if !uuidRE.MatchString(id) {
			apiError(w, 404, "Устройство не найдено")
			return
		}
		k := awg.NewKeys()
		p := store.Profile{ID: cryptobox.ID(), DeviceID: id, PublicKey: k.Public}
		p.EncryptedKeys = a.box.Seal(awg.Marshal(k), "profile:"+p.ID)
		p, err := a.db.Issue(r.Context(), s.User, p)
		if a.vpnError(w, err) {
			return
		}
		jsonResponse(w, 202, p)
	}))
	mux.HandleFunc("POST /api/devices/{id}/revoke", a.auth(false, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		id := r.PathValue("id")
		if !uuidRE.MatchString(id) {
			apiError(w, 404, "Устройство не найдено")
			return
		}
		if a.vpnError(w, a.db.Revoke(r.Context(), s.User, id)) {
			return
		}
		jsonResponse(w, 202, map[string]string{"status": "revoking"})
	}))
	mux.HandleFunc("GET /api/profiles/{id}/download", a.auth(false, a.downloadProfile))
	mux.HandleFunc("GET /api/profiles/{id}/qr", a.auth(false, a.downloadProfile))
	mux.HandleFunc("GET /api/admin/jobs", a.auth(true, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		v, err := a.db.Jobs(r.Context())
		if err != nil {
			a.failure(w, err)
			return
		}
		jsonResponse(w, 200, v)
	}))
	mux.HandleFunc("POST /api/admin/servers/{id}/check", a.auth(true, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		id := r.PathValue("id")
		if !uuidRE.MatchString(id) {
			apiError(w, 404, "Сервер не найден")
			return
		}
		j, err := a.db.QueueServer(r.Context(), s.User, id, "check", "", 0, nil)
		if a.vpnError(w, err) {
			return
		}
		jsonResponse(w, 202, map[string]string{"job_id": j})
	}))
	mux.HandleFunc("POST /api/admin/servers/{id}/deploy", a.auth(true, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		id := r.PathValue("id")
		if !uuidRE.MatchString(id) {
			apiError(w, 404, "Сервер не найден")
			return
		}
		var v struct {
			Endpoint string `json:"endpoint"`
			Port     int    `json:"port"`
		}
		if !decode(w, r, &v) {
			return
		}
		if v.Port < 1 || v.Port > 65535 || (net.ParseIP(v.Endpoint) == nil && !hostnameRE.MatchString(v.Endpoint)) {
			apiError(w, 400, "Проверьте публичный адрес и UDP-порт")
			return
		}
		if !deployer.ValidImage(a.cfg.AWGImage) {
			apiError(w, 503, "Образ AmneziaWG ещё не настроен. Обновите панель из GitHub CI")
			return
		}
		settings := awg.NewSettings()
		j, err := a.db.QueueServer(r.Context(), s.User, id, "deploy", v.Endpoint, v.Port, a.box.Seal(awg.Marshal(settings), "vpn:"+id))
		if a.vpnError(w, err) {
			return
		}
		jsonResponse(w, 202, map[string]string{"job_id": j})
	}))
	mux.HandleFunc("POST /api/admin/servers/{id}/default", a.auth(true, func(w http.ResponseWriter, r *http.Request, s store.Session) {
		id := r.PathValue("id")
		if !uuidRE.MatchString(id) {
			apiError(w, 404, "Сервер не найден")
			return
		}
		if a.vpnError(w, a.db.SetDefaultServer(r.Context(), s.User, id)) {
			return
		}
		w.WriteHeader(204)
	}))
}
func (a *App) vpnError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, 404, "Не найдено")
	} else if errors.Is(err, store.ErrOutboundInUse) {
		apiError(w, 409, "Сначала переключите связанные VPN-серверы на другой выход и дождитесь применения.")
	} else if errors.Is(err, store.ErrOutboundUnavailable) {
		apiError(w, 409, "Выберите развёрнутый выходной сервер или проверьте SSH и повторите установку.")
	} else if errors.Is(err, store.ErrOutboundDedicated) {
		apiError(w, 409, "Для выхода нужен отдельный VPS с публичным IPv4. На нём нельзя разворачивать клиентский VPN.")
	} else if errors.Is(err, store.ErrXrayHost) {
		apiError(w, 400, "Для XHTTP укажите IPv4 в адресе SSH и освободите TCP-порт 443 для сайта.")
	} else if errors.Is(err, store.ErrXrayConfig) {
		apiError(w, 400, "Проверьте режим Xray и домен. Для XHTTP укажите имя сайта без схемы, порта и пути.")
	} else if errors.Is(err, store.ErrXrayHidden) {
		apiError(w, 400, "Сначала разверните XHTTP без публикации и проверьте подключение.")
	} else if errors.Is(err, store.ErrXrayPending) {
		apiError(w, 409, "Для публикации XHTTP дождитесь успешной проверки последнего изменения.")
	} else if errors.Is(err, store.ErrXrayImmutable) {
		apiError(w, 409, "Нельзя сменить режим Xray. Исправить домен можно только после ошибки первой установки до следующей попытки.")
	} else if errors.Is(err, store.ErrGuarded) {
		apiError(w, 409, "Измените порт SSH в настройках защиты VPS. Перед добавлением второго протокола отключите защиту и включите её снова после установки.")
	} else if errors.Is(err, store.ErrGuardPort) {
		apiError(w, 400, "Проверьте порт SSH. Укажите текущий, исходный или свободный порт от 1024 до 65535. Порт 443 зарезервирован.")
	} else if errors.Is(err, store.ErrServerChanged) {
		apiError(w, 409, "Параметры сервера изменились. Откройте форму заново.")
	} else if errors.Is(err, store.ErrServerBusy) {
		apiError(w, 409, "Выполняется операция на VPS. Повторите после её завершения.")
	} else if errors.Is(err, store.ErrConflict) {
		apiError(w, 409, "Операция пока недоступна: дождитесь применения профиля, выберите готовый сервер или завершите отзыв.")
	} else {
		a.failure(w, err)
	}
	return true
}
func (a *App) downloadProfile(w http.ResponseWriter, r *http.Request, session store.Session) {
	id := r.PathValue("id")
	if !uuidRE.MatchString(id) {
		apiError(w, 404, "Профиль не найден")
		return
	}
	p, t, err := a.db.Download(r.Context(), session.User, id)
	if a.vpnError(w, err) {
		return
	}
	raw, err := a.box.Open(p.EncryptedKeys, "profile:"+p.ID)
	if err != nil {
		a.failure(w, errors.New("profile decryption failed"))
		return
	}
	defer clear(raw)
	cfg, err := a.box.Open(t.EncryptedSettings, "vpn:"+t.ID)
	if err != nil {
		a.failure(w, errors.New("VPN settings decryption failed"))
		return
	}
	defer clear(cfg)
	var k awg.Keys
	var s awg.Settings
	if json.Unmarshal(raw, &k) != nil || json.Unmarshal(cfg, &s) != nil {
		a.failure(w, errors.New("invalid stored profile"))
		return
	}
	profile := s.Client(k, p.Address, t.Endpoint, t.VPNPort, t.Signature)
	if r.Pattern == "GET /api/profiles/{id}/qr" {
		png, err := qrcode.Encode(profile, qrcode.Medium, 768)
		if err != nil {
			png, err = qrcode.Encode(profile, qrcode.Low, 768)
		}
		if err != nil {
			a.failure(w, errors.New("QR generation failed"))
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(png)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, profileFilename(p)))
	w.Write([]byte(profileMetadata(p) + profile))
}
