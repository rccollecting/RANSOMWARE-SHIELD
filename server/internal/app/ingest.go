package app

import (
	"context"
	"fmt"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// Límites de la ingesta.
const (
	MaxBatchEvents   = 500
	maxFutureSkew    = 10 * time.Minute
	RetentionDays    = 90
	maxDetailEntries = 64
	// signalLinkWindow: señales previas a la decisión que se asocian al
	// incidente nuevo (la ventana de decaimiento máxima de la política).
	signalLinkWindow = time.Hour
)

// IngestEvents procesa un lote del outbox del agente. Idempotente por id de
// evento. Un evento mal formado se cuenta como rechazado y no frena el lote;
// una falla de la base devuelve error (503) y el agente reintenta todo.
func (s *Services) IngestEvents(ctx context.Context, der []byte, batch shieldv1.EventBatch) (shieldv1.EventBatchResult, error) {
	var res shieldv1.EventBatchResult
	if len(batch.Events) > MaxBatchEvents {
		return res, domain.Errf(domain.CodeValidation, "el lote admite hasta %d eventos", MaxBatchEvents)
	}
	now := s.now()
	err := s.withAgent(ctx, der, agentOpts{lock: true}, func(ctx context.Context, tx ports.TenantTx, h domain.Host, _ ports.AgentIdentity) error {
		res = shieldv1.EventBatchResult{}
		st := &ingestState{host: h}
		for i := range batch.Events {
			ev := batch.Events[i]
			if err := validateEvent(&ev, now); err != nil {
				res.Rejected++
				s.Log.Warn("evento de agente rechazado", "host", h.ID, "evento", truncate(ev.ID, 64), "motivo", err.Error())
				continue
			}
			dup := false
			err := tx.Savepoint(ctx, func(ctx context.Context) error {
				fresh, err := tx.InsertEventID(ctx, ev.ID, h.ID, now)
				if err != nil {
					return err
				}
				if !fresh {
					dup = true
					return nil
				}
				return s.ingestOne(ctx, tx, st, ev, now)
			})
			switch {
			case err == nil && dup:
				res.Duplicates++
			case err == nil:
				res.Accepted++
			case isDataError(err):
				res.Rejected++
				st.resetIncident() // el savepoint deshizo lo que hubiera creado
				s.Log.Warn("evento de agente rechazado por la base", "host", h.ID, "evento", ev.ID, "err", err.Error())
			default:
				return err
			}
		}
		return nil
	})
	return res, err
}

func isDataError(err error) bool {
	e, ok := domain.AsError(err)
	return ok && (e.Code == domain.CodeValidation || e.Code == domain.CodeConflict)
}

type ingestState struct {
	host      domain.Host
	incLoaded bool
	incident  *domain.Incident
}

func (st *ingestState) resetIncident() { st.incLoaded, st.incident = false, nil }

func (st *ingestState) activeIncident(ctx context.Context, tx ports.TenantTx) (*domain.Incident, error) {
	if st.incLoaded {
		return st.incident, nil
	}
	inc, err := tx.ActiveIncidentForHost(ctx, st.host.ID)
	switch {
	case err == nil:
		st.incident = &inc
	case domain.IsNotFound(err):
		st.incident = nil
	default:
		return nil, err
	}
	st.incLoaded = true
	return st.incident, nil
}

func (s *Services) ingestOne(ctx context.Context, tx ports.TenantTx, st *ingestState, ev shieldv1.AgentEvent, now time.Time) error {
	switch ev.Kind {
	case shieldv1.EventSignal:
		return s.ingestSignal(ctx, tx, st, ev, now)
	case shieldv1.EventDecision:
		return s.ingestDecision(ctx, tx, st, ev, now)
	case shieldv1.EventAudit:
		return s.ingestAudit(ctx, tx, st, ev, now)
	}
	return domain.Errf(domain.CodeValidation, "kind %q no soportado en E1", ev.Kind)
}

func (s *Services) ingestSignal(ctx context.Context, tx ports.TenantTx, st *ingestState, ev shieldv1.AgentEvent, now time.Time) error {
	sig := *ev.Signal
	inc, err := st.activeIncident(ctx, tx)
	if err != nil {
		return err
	}
	rec := domain.SignalRecord{Signal: sig, EventID: ev.ID, HostID: st.host.ID}
	if inc != nil {
		rec.IncidentID = inc.ID
	}
	if err := tx.InsertSignal(ctx, rec, now); err != nil {
		return err
	}
	if sig.Type == shieldv1.SigAgentTamper {
		return tx.CreateAlert(ctx, domain.Alert{ID: domain.NewID(), TS: now, HostID: st.host.ID, Kind: domain.AlertTamper,
			Message: truncate(fmt.Sprintf("señal agent_tamper en %s%s", st.host.Hostname, detailSuffix(sig.Detail)), 1000)})
	}
	return nil
}

func detailSuffix(d map[string]string) string {
	if r := d["reason"]; r != "" {
		return ": " + r
	}
	if r := d["detail"]; r != "" {
		return ": " + r
	}
	return ""
}

func (s *Services) ingestDecision(ctx context.Context, tx ports.TenantTx, st *ingestState, ev shieldv1.AgentEvent, now time.Time) error {
	d := *ev.Decision
	inc, err := st.activeIncident(ctx, tx)
	if err != nil {
		return err
	}
	rec := domain.DecisionRecord{Decision: d, EventID: ev.ID, HostID: st.host.ID}
	data := mustJSON(map[string]any{"decision_id": d.ID, "level": d.Level, "prev_level": d.PrevLevel, "score": d.Score,
		"mode": d.Mode, "actions": d.Actions})
	switch {
	case domain.OpensIncident(d.Level) && inc == nil:
		n := domain.NewIncidentFromDecision(st.host.TenantID, st.host.ID, st.host.Hostname, d, now)
		if err := tx.CreateIncident(ctx, n); err != nil {
			return err
		}
		if err := tx.AddIncidentEvent(ctx, domain.IncidentEvent{ID: domain.NewID(), IncidentID: n.ID, TS: now,
			Kind: domain.IncEventCreated, Message: n.Title, Data: data}); err != nil {
			return err
		}
		// La evidencia previa (ventana de correlación) queda en el incidente.
		if _, err := tx.LinkRecentSignals(ctx, n.ID, st.host.ID, d.TS.Add(-signalLinkWindow)); err != nil {
			return err
		}
		st.incident, st.incLoaded = &n, true
		rec.IncidentID = n.ID
	case inc != nil:
		cur := *inc
		changed := domain.ApplyDecision(&cur, d, now)
		if err := tx.UpdateIncident(ctx, cur); err != nil {
			return err
		}
		kind := domain.IncEventDecision
		msg := fmt.Sprintf("decisión %s (score %d)", d.Level, d.Score)
		if changed {
			kind = domain.IncEventLevelChanged
			msg = fmt.Sprintf("subió a %s (score %d): %s", d.Level, d.Score, cur.Title)
		}
		if err := tx.AddIncidentEvent(ctx, domain.IncidentEvent{ID: domain.NewID(), IncidentID: cur.ID, TS: now,
			Kind: kind, Message: msg, Data: data}); err != nil {
			return err
		}
		*inc = cur
		rec.IncidentID = cur.ID
	}
	return tx.InsertDecision(ctx, rec, now)
}

func (s *Services) ingestAudit(ctx context.Context, tx ports.TenantTx, st *ingestState, ev shieldv1.AgentEvent, now time.Time) error {
	a := *ev.Audit
	if err := tx.InsertAgentAudit(ctx, domain.AgentAuditRecord{EventID: ev.ID, HostID: st.host.ID, TS: ev.TS, Entry: a}, now); err != nil {
		return err
	}
	var kind domain.AlertKind
	var msg string
	switch a.Kind {
	case shieldv1.AuditPolicyRejectedGuardrail:
		kind = domain.AlertPolicyRejectedGuardrail
		msg = "PRIORIDAD ALTA: el agente de %s rechazó una política firmada por violar sus límites (posible compromiso del servidor o bug): %s"
	case shieldv1.AuditPolicyRejectedSignature:
		kind = domain.AlertPolicyRejectedSignature
		msg = "el agente de %s rechazó una política por firma inválida: %s"
	case shieldv1.AuditTamper:
		kind = domain.AlertTamper
		msg = "el agente de %s reportó manipulación: %s"
	default:
		return nil
	}
	if err := tx.CreateAlert(ctx, domain.Alert{ID: domain.NewID(), TS: now, HostID: st.host.ID, Kind: kind,
		Message: truncate(fmt.Sprintf(msg, st.host.Hostname, a.Message), 1000)}); err != nil {
		return err
	}
	if a.Kind == shieldv1.AuditPolicyRejectedGuardrail || a.Kind == shieldv1.AuditPolicyRejectedSignature {
		return s.auditSystem(ctx, tx, "agent:"+st.host.ID, "agent_policy_rejected", "host:"+st.host.ID,
			map[string]any{"kind": a.Kind, "message": truncate(a.Message, 1000), "detail": a.Detail, "event_id": ev.ID})
	}
	return nil
}

// validateEvent controla forma y límites antes de tocar la base. Ajusta ts:
// en el futuro (reloj adelantado) se lleva a la hora de recepción; más viejo
// que la retención se rechaza (no hay partición).
func validateEvent(ev *shieldv1.AgentEvent, now time.Time) error {
	if !domain.IsUUID(ev.ID) {
		return fmt.Errorf("id de evento inválido")
	}
	ev.ID = domain.NormalizeID(ev.ID)
	if ev.TS.IsZero() {
		return fmt.Errorf("ts vacío")
	}
	fixTS := func(t time.Time) (time.Time, error) {
		if t.IsZero() {
			t = ev.TS
		}
		if t.After(now.Add(maxFutureSkew)) {
			t = now
		}
		if t.Before(now.Add(-(RetentionDays - 1) * 24 * time.Hour)) {
			return t, fmt.Errorf("evento más viejo que la retención de %d días", RetentionDays)
		}
		return t.UTC(), nil
	}
	var err error
	if ev.TS, err = fixTS(ev.TS); err != nil {
		return err
	}
	switch ev.Kind {
	case shieldv1.EventSignal:
		s := ev.Signal
		if s == nil {
			return fmt.Errorf("evento signal sin signal")
		}
		if !s.Type.Known() {
			return fmt.Errorf("tipo de señal desconocido")
		}
		if s.ID == "" || len(s.ID) > 128 || len(s.Image) > 2048 || len(s.Path) > 4096 || len(s.ImageSHA256) > 64 || len(s.Signer) > 1024 {
			return fmt.Errorf("campos de la señal vacíos o demasiado largos")
		}
		if !in01(s.Severity) || !in01(s.Confidence) || !in01(s.P) {
			return fmt.Errorf("severity, confidence y p deben estar entre 0 y 1")
		}
		if err := checkDetail(s.Detail); err != nil {
			return err
		}
		if s.TS, err = fixTS(s.TS); err != nil {
			return err
		}
	case shieldv1.EventDecision:
		d := ev.Decision
		if d == nil {
			return fmt.Errorf("evento decision sin decision")
		}
		if d.ID == "" || len(d.ID) > 128 || len(d.AttributedImage) > 2048 {
			return fmt.Errorf("campos de la decisión vacíos o demasiado largos")
		}
		if !validLevel(d.Level) || (d.PrevLevel != "" && !validLevel(d.PrevLevel)) {
			return fmt.Errorf("nivel inválido")
		}
		if d.PrevLevel == "" {
			d.PrevLevel = shieldv1.LevelNone
		}
		if d.Mode == "" {
			d.Mode = shieldv1.ModeShadow
		}
		if d.Mode != shieldv1.ModeShadow && d.Mode != shieldv1.ModeEnforce {
			return fmt.Errorf("modo inválido")
		}
		if d.Score < 0 || d.Score > 100 || d.PolicyVersion < 0 || len(d.Contributors) > 64 || len(d.Actions) > 16 {
			return fmt.Errorf("valores de la decisión fuera de rango")
		}
		for _, c := range d.Contributors {
			if !c.Type.Known() || !in01(c.P) || c.N < 0 {
				return fmt.Errorf("contribuyente inválido")
			}
		}
		for _, a := range d.Actions {
			switch a.Kind {
			case shieldv1.ActionRequestApproval, shieldv1.ActionKillProcess, shieldv1.ActionCutSMB, shieldv1.ActionIsolateFull:
			default:
				return fmt.Errorf("acción desconocida")
			}
			if len(a.Reason) > 1024 {
				return fmt.Errorf("motivo de acción demasiado largo")
			}
		}
		if d.TS, err = fixTS(d.TS); err != nil {
			return err
		}
	case shieldv1.EventAudit:
		a := ev.Audit
		if a == nil {
			return fmt.Errorf("evento audit sin audit")
		}
		if a.Kind == "" || len(a.Kind) > 64 || len(a.Message) > 4096 {
			return fmt.Errorf("auditoría con kind vacío o campos demasiado largos")
		}
		if err := checkDetail(a.Detail); err != nil {
			return err
		}
	case shieldv1.EventResponse:
		return fmt.Errorf("los eventos response son de la Entrega 2")
	default:
		return fmt.Errorf("kind de evento desconocido")
	}
	return nil
}

func checkDetail(d map[string]string) error {
	if len(d) > maxDetailEntries {
		return fmt.Errorf("detail con demasiadas entradas")
	}
	for k, v := range d {
		if len(k) > 128 || len(v) > 4096 {
			return fmt.Errorf("detail con valores demasiado largos")
		}
	}
	return nil
}

func in01(f float64) bool { return f >= 0 && f <= 1 }
