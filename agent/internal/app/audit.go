package app

import (
	"log/slog"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Auditor escribe la auditoría local append-only y la reporta al servidor
// por el outbox (misma transacción: orden y dedupe del resto de eventos).
type Auditor struct {
	store ports.Store
	clock ports.Clock
	log   *slog.Logger
	wake  func()
}

// NewAuditor arma el auditor. wake (opcional) despierta al envío del outbox.
func NewAuditor(st ports.Store, clock ports.Clock, log *slog.Logger, wake func()) *Auditor {
	return &Auditor{store: st, clock: clock, log: log, wake: wake}
}

// Record registra la entrada localmente y la encola para el servidor.
func (a *Auditor) Record(e shieldv1.AuditEntry) {
	now := a.clock.Now()
	evt := shieldv1.AgentEvent{ID: NewUUID(), Kind: shieldv1.EventAudit, TS: now, Audit: &e}
	if _, err := a.store.RecordAudit(now, e, &evt); err != nil {
		a.log.Error("no se pudo escribir la auditoría local", "kind", e.Kind, "err", err)
		return
	}
	a.log.Info("auditoría", "kind", e.Kind, "msg", e.Message, "detail", e.Detail)
	if a.wake != nil {
		a.wake()
	}
}

// RecordLocal registra solo en la auditoría local (sin reporte). Se usa para
// lo que no tiene sentido mandar al servidor, como un evento que el propio
// servidor rechazó.
func (a *Auditor) RecordLocal(e shieldv1.AuditEntry) {
	if _, err := a.store.RecordAudit(a.clock.Now(), e, nil); err != nil {
		a.log.Error("no se pudo escribir la auditoría local", "kind", e.Kind, "err", err)
	}
}
