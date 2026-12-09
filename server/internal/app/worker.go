package app

import (
	"context"
	"fmt"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// Intervalos del worker.
const (
	SilentHostsEvery = 30 * time.Second
	MaintenanceEvery = time.Hour
	eventIDRetention = (RetentionDays + 1) * 24 * time.Hour
)

// PartitionWindow devuelve desde cuándo y cuántos meses de particiones se
// aseguran (mismo criterio que migrate): cubre la retención hacia atrás y
// unos meses hacia adelante.
func PartitionWindow(now time.Time) (time.Time, int) {
	return now.Add(-(RetentionDays + 2) * 24 * time.Hour), 7
}

// RunWorker corre los trabajos periódicos hasta que ctx se cancela.
func (s *Services) RunWorker(ctx context.Context) error {
	s.Log.Info("worker iniciado", "silenciosos_cada", SilentHostsEvery.String(), "mantenimiento_cada", MaintenanceEvery.String())
	s.runMaintenance(ctx)
	s.runSilent(ctx)
	silent := time.NewTicker(SilentHostsEvery)
	defer silent.Stop()
	maint := time.NewTicker(MaintenanceEvery)
	defer maint.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Log.Info("worker detenido")
			return nil
		case <-silent.C:
			s.runSilent(ctx)
		case <-maint.C:
			s.runMaintenance(ctx)
		}
	}
}

func (s *Services) runSilent(ctx context.Context) {
	n, err := s.CheckSilentHosts(ctx)
	if err != nil {
		s.Log.Error("worker: revisión de hosts sin contacto falló", "err", err)
		return
	}
	if n > 0 {
		s.Log.Warn("worker: hosts sin contacto", "nuevos", n)
	}
}

func (s *Services) runMaintenance(ctx context.Context) {
	if err := s.Maintenance(ctx); err != nil {
		s.Log.Error("worker: mantenimiento falló", "err", err)
	}
}

// CheckSilentHosts marca los hosts sin heartbeat hace más de 3 × intervalo:
// alerta heartbeat_lost y un evento en su incidente activo (o un incidente
// nuevo del lado servidor). Una sola vez por corte: se limpia cuando vuelve.
func (s *Services) CheckSilentHosts(ctx context.Context) (int, error) {
	now := s.now()
	cutoff := now.Add(-3 * s.Settings.Heartbeat())
	refs, err := s.Store.SilentHosts(ctx, cutoff)
	if err != nil {
		return 0, err
	}
	marked := 0
	for _, r := range refs {
		err := s.Store.WithTenant(ctx, r.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
			ok, err := tx.MarkHeartbeatLost(ctx, r.ID, cutoff, now)
			if err != nil || !ok {
				return err
			}
			h, err := tx.GetHost(ctx, r.ID)
			if err != nil {
				return err
			}
			last := "nunca"
			if h.LastSeenAt != nil {
				last = h.LastSeenAt.UTC().Format(time.RFC3339)
			}
			msg := fmt.Sprintf("%s está sin contacto: último heartbeat %s (posible sabotaje o equipo apagado)", h.Hostname, last)
			if err := tx.CreateAlert(ctx, domain.Alert{ID: domain.NewID(), TS: now, HostID: h.ID, Kind: domain.AlertHeartbeatLost, Message: msg}); err != nil {
				return err
			}
			data := mustJSON(map[string]any{"last_seen_at": h.LastSeenAt, "score": h.Score, "level": h.Level})
			inc, err := tx.ActiveIncidentForHost(ctx, h.ID)
			switch {
			case err == nil:
				inc.UpdatedAt = now
				if err := tx.UpdateIncident(ctx, inc); err != nil {
					return err
				}
				if err := tx.AddIncidentEvent(ctx, domain.IncidentEvent{ID: domain.NewID(), IncidentID: inc.ID, TS: now,
					Kind: domain.IncEventHeartbeatLost, Message: msg, Data: data}); err != nil {
					return err
				}
			case domain.IsNotFound(err):
				n := domain.NewHeartbeatLostIncident(h.TenantID, h.ID, h.Hostname, h.Score, now)
				if err := tx.CreateIncident(ctx, n); err != nil {
					return err
				}
				if err := tx.AddIncidentEvent(ctx, domain.IncidentEvent{ID: domain.NewID(), IncidentID: n.ID, TS: now,
					Kind: domain.IncEventHeartbeatLost, Message: msg, Data: data}); err != nil {
					return err
				}
			default:
				return err
			}
			marked++
			return s.auditSystem(ctx, tx, "worker", "host_heartbeat_lost", "host:"+h.ID, map[string]any{"last_seen_at": h.LastSeenAt})
		})
		if err != nil {
			s.Log.Error("worker: no se pudo marcar host sin contacto", "tenant", r.TenantID, "host", r.ID, "err", err)
		}
	}
	return marked, nil
}

// Maintenance crea particiones, borra las de más de 90 días y limpia
// sesiones, tokens vencidos y ids de eventos viejos.
func (s *Services) Maintenance(ctx context.Context) error {
	now := s.now()
	from, months := PartitionWindow(now)
	created, err := s.Store.EnsurePartitions(ctx, from, months)
	if err != nil {
		return fmt.Errorf("particiones: %w", err)
	}
	dropped, err := s.Store.DropPartitionsBefore(ctx, now.Add(-RetentionDays*24*time.Hour))
	if err != nil {
		return fmt.Errorf("borrado de particiones: %w", err)
	}
	ids, err := s.Store.TenantIDs(ctx)
	if err != nil {
		return err
	}
	if pid, err := s.Store.PlatformTenantID(ctx); err == nil {
		ids = append(ids, pid)
	}
	var sessions, tokens, events int64
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		err := s.Store.WithTenant(ctx, id, func(ctx context.Context, tx ports.TenantTx) error {
			n, err := tx.DeleteExpiredSessions(ctx, now)
			if err != nil {
				return err
			}
			sessions += n
			if n, err = tx.DeleteExpiredTokens(ctx, now.Add(-7*24*time.Hour)); err != nil {
				return err
			}
			tokens += n
			if n, err = tx.DeleteOldEventIDs(ctx, now.Add(-eventIDRetention)); err != nil {
				return err
			}
			events += n
			return nil
		})
		if err != nil {
			s.Log.Error("worker: limpieza del tenant falló", "tenant", id, "err", err)
		}
	}
	s.Log.Info("worker: mantenimiento", "particiones_creadas", created, "particiones_borradas", dropped,
		"sesiones_borradas", sessions, "tokens_borrados", tokens, "event_ids_borrados", events)
	return nil
}
