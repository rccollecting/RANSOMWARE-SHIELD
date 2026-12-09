//go:build windows

package svc

import (
	"context"
	"log/slog"
	"time"

	wsvc "golang.org/x/sys/windows/svc"
)

// IsService informa si el proceso lo arrancó el SCM.
func IsService() (bool, error) { return wsvc.IsWindowsService() }

type handler struct {
	run func(ctx context.Context) error
	log *slog.Logger
}

// Execute implementa svc.Handler. Si run termina con error el servicio sale
// con código 1 y el SCM aplica las acciones de recuperación.
func (h *handler) Execute(_ []string, r <-chan wsvc.ChangeRequest, s chan<- wsvc.Status) (bool, uint32) {
	s <- wsvc.Status{State: wsvc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	s <- wsvc.Status{State: wsvc.Running, Accepts: wsvc.AcceptStop | wsvc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				h.log.Error("el servicio terminó con error", "err", err)
				return true, 1
			}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case wsvc.Interrogate:
				s <- c.CurrentStatus
			case wsvc.Stop, wsvc.Shutdown:
				h.log.Info("pedido de parada del SCM", "cmd", c.Cmd)
				s <- wsvc.Status{State: wsvc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
					h.log.Warn("el servicio no terminó en 20 s")
				}
				return false, 0
			}
		}
	}
}

// RunService corre run como servicio Windows llamado name.
func RunService(name string, log *slog.Logger, run func(ctx context.Context) error) error {
	return wsvc.Run(name, &handler{run: run, log: log})
}
