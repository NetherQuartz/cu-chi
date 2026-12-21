package worker

import (
	"context"
	"errors"
	"time"

	"github.com/NetherQuartz/cu-chi/internal/deployer"
)

type guardRemote interface {
	Harden(context.Context, deployer.Credentials, deployer.GuardPolicy) (string, error)
}

// HardenNext runs on the same elected worker as deployments. The durable
// queued/running flag excludes edits from enqueue through the receipt write.
func (w *Worker) HardenNext(ctx context.Context) error {
	remote, ok := w.Remote.(guardRemote)
	j, err := w.DB.NextHardening(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return w.DB.FinishHardening(ctx, j, "", "Обновите приложение для управления защитой VPS.")
	}
	guard, err := w.DB.BeginServerUse(ctx, j.ID)
	if err != nil {
		return err
	}
	defer guard.Rollback(context.Background())
	t, err := w.DB.Target(ctx, j.ID)
	if err != nil {
		return err
	}
	c, key, err := w.credentials(t)
	if err != nil {
		return w.DB.FinishHardening(ctx, j, "", "Не удалось прочитать данные доступа SSH.")
	}
	defer clear(key)
	op, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	source, err := remote.Harden(op, c, deployer.GuardPolicy{
		ServerID: j.ID, Operation: j.Operation, PreviousSource: j.PreviousSource, Enabled: j.Enabled, RestrictSSH: j.RestrictSSH, WasEnabled: j.WasEnabled,
		Port: j.Port, OriginalPort: j.OriginalPort, AWGPort: j.AWGPort, Xray: j.Xray,
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return w.DB.FinishHardening(ctx, j, source, hardeningMessage(err))
}

func hardeningMessage(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, deployer.ErrHostKey) {
		return "Ключ хоста SSH изменился. Проверьте сервер через консоль провайдера."
	}
	switch err.Error() {
	case "guard_port":
		return "На VPS этот TCP-порт уже занят. Выберите другой порт SSH."
	case "guard_busy", "guard_expired":
		return "Ожидается откат предыдущей попытки. Повторите через две минуты."
	case "guard_prerequisites":
		return "Проверьте Ubuntu 24.04 или 26.04, systemd и возможность установить nftables на VPS."
	case "guard_conflict":
		return "На VPS активен UFW или firewalld. Сначала проверьте действующие правила через консоль провайдера."
	case "guard_owner":
		return "На сервере обнаружены чужие настройки защиты. Проверьте VPS через консоль провайдера."
	case "guard_source":
		return "Не удалось определить IP, с которого NAS подключается к VPS."
	case "guard_drift":
		return "Настройки SSH или сетевые правила VPS расходятся с данными панели. Проверьте их через консоль провайдера."
	case "guard_rules":
		return "VPS не принял правила nftables. Проверьте поддержку сетевого фильтра на сервере."
	case "guard_probe":
		return "Проверка нового входа SSH не прошла. Проверьте порт в firewall провайдера. На VPS предусмотрен откат в течение двух минут."
	case "guard_unknown":
		return "Нет подтверждения от VPS. Проверьте оба порта через консоль провайдера."
	}
	return "Не удалось подтвердить защиту VPS. Проверьте доступ по SSH, права администратора и сетевые правила провайдера."
}

var _ guardRemote = deployer.SSH{}
