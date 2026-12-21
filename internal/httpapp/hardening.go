package httpapp

import (
	"net/http"

	"github.com/NetherQuartz/cu-chi/internal/store"
)

func (a *App) hardenServer(w http.ResponseWriter, r *http.Request, s store.Session) {
	id := r.PathValue("id")
	if !uuidRE.MatchString(id) {
		apiError(w, 404, "Сервер не найден")
		return
	}
	var v struct {
		Revision int64 `json:"edit_revision"`
		Enabled  *bool `json:"enabled"`
		Port     int   `json:"ssh_port"`
		Restrict bool  `json:"restrict_ssh"`
		AWGPort  int   `json:"awg_port"`
		Xray     bool  `json:"xray"`
		Confirm  bool  `json:"confirm"`
	}
	if !decode(w, r, &v) {
		return
	}
	if !v.Confirm || v.Enabled == nil || v.Revision < 1 || (!*v.Enabled && (v.Port != 0 || v.Restrict)) {
		apiError(w, 400, "Подтвердите изменение правил доступа к VPS")
		return
	}
	if a.vpnError(w, a.db.QueueHardening(r.Context(), s.User, id, v.Revision, *v.Enabled, v.Port, v.Restrict, v.AWGPort, v.Xray)) {
		return
	}
	jsonResponse(w, 202, map[string]string{"status": "queued"})
}
