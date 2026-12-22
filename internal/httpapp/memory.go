package httpapp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
	"github.com/NetherQuartz/cu-chi/internal/store"
	"github.com/NetherQuartz/cu-chi/internal/worker"
)

func (a *App) checkMemory(w http.ResponseWriter, r *http.Request, s store.Session) {
	id := r.PathValue("id")
	if !uuidRE.MatchString(id) {
		apiError(w, 404, "Сервер не найден")
		return
	}
	if !decode(w, r, &struct{}{}) {
		return
	}
	if !a.memoryBusy.CompareAndSwap(false, true) {
		apiError(w, 409, "Диагностика памяти уже выполняется. Дождитесь её завершения.")
		return
	}
	defer a.memoryBusy.Store(false)
	ctx, cancel := context.WithTimeout(r.Context(), 24*time.Second)
	defer cancel()
	inspector := worker.Worker{DB: a.db, Box: a.box}
	report, err := inspector.MemoryCheck(ctx, s.User, id, a.memoryProbe)
	switch {
	case err == nil:
		jsonResponse(w, 200, report)
	case errors.Is(err, store.ErrNotFound):
		apiError(w, 404, "Сервер XHTTP не найден")
	case errors.Is(err, deployer.ErrHostKey):
		apiError(w, 409, "Отпечаток SSH не совпадает. Проверьте ключ сервера.")
	case ctx.Err() != nil:
		apiError(w, 504, "Сервер не успел завершить проверку памяти")
	default:
		apiError(w, 502, "Не удалось получить данные о памяти через SSH")
	}
}
