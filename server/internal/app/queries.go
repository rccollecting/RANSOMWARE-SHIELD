package app

import (
	"context"
	"path"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// Límites de lectura.
const (
	maxTimelineHours = 720
	maxListRows      = 2000
)

// HostInfo es un host con los campos derivados de la vista.
type HostInfo struct {
	Host                 domain.Host
	Online               bool
	PolicyVersionCurrent int64
}

// Dashboard devuelve el resumen del tenant.
func (s *Services) Dashboard(ctx context.Context, a Actor) (domain.Dashboard, error) {
	if err := require(a, domain.PermRead); err != nil {
		return domain.Dashboard{}, err
	}
	var d domain.Dashboard
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		d, err = tx.Dashboard(ctx, s.now().Add(-3*s.Settings.Heartbeat()))
		return err
	})
	if err != nil {
		return d, err
	}
	// Siempre las cuatro claves (contrato).
	byLevel := map[string]int{"none": 0, "medium": 0, "high": 0, "critical": 0}
	for k, v := range d.HostsByLevel {
		if _, ok := byLevel[k]; ok {
			byLevel[k] = v
		}
	}
	d.HostsByLevel = byLevel
	return d, nil
}

func (s *Services) currentPolicyVersion(ctx context.Context, tx ports.TenantTx) (int64, error) {
	p, err := tx.LatestPolicy(ctx)
	if domain.IsNotFound(err) {
		return 0, nil
	}
	return p.Version, err
}

func (s *Services) hostInfo(h domain.Host, cur int64, now time.Time) HostInfo {
	return HostInfo{Host: h, Online: h.Online(now, s.Settings.Heartbeat()), PolicyVersionCurrent: cur}
}

// ListHosts lista los hosts del tenant.
func (s *Services) ListHosts(ctx context.Context, a Actor) ([]HostInfo, error) {
	if err := require(a, domain.PermRead); err != nil {
		return nil, err
	}
	now := s.now()
	var out []HostInfo
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		cur, err := s.currentPolicyVersion(ctx, tx)
		if err != nil {
			return err
		}
		hs, err := tx.ListHosts(ctx)
		if err != nil {
			return err
		}
		out = make([]HostInfo, 0, len(hs))
		for _, h := range hs {
			out = append(out, s.hostInfo(h, cur, now))
		}
		return nil
	})
	return out, err
}

// GetHost devuelve un host.
func (s *Services) GetHost(ctx context.Context, a Actor, id string) (HostInfo, error) {
	if err := require(a, domain.PermRead); err != nil {
		return HostInfo{}, err
	}
	if !domain.IsUUID(id) {
		return HostInfo{}, domain.ErrNotFound
	}
	now := s.now()
	var out HostInfo
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		h, err := tx.GetHost(ctx, id)
		if err != nil {
			return err
		}
		cur, err := s.currentPolicyVersion(ctx, tx)
		if err != nil {
			return err
		}
		out = s.hostInfo(h, cur, now)
		return nil
	})
	return out, err
}

// Timeline son las señales y decisiones de un host en las últimas horas.
type Timeline struct {
	Signals   []domain.SignalRecord
	Decisions []domain.DecisionRecord
}

// HostTimeline devuelve la línea de tiempo de un host.
func (s *Services) HostTimeline(ctx context.Context, a Actor, id string, hours int) (Timeline, error) {
	if err := require(a, domain.PermRead); err != nil {
		return Timeline{}, err
	}
	if !domain.IsUUID(id) {
		return Timeline{}, domain.ErrNotFound
	}
	if hours <= 0 {
		hours = 24
	}
	if hours > maxTimelineHours {
		return Timeline{}, domain.Errf(domain.CodeValidation, "hours admite hasta %d", maxTimelineHours)
	}
	since := s.now().Add(-time.Duration(hours) * time.Hour)
	var out Timeline
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		if _, err := tx.GetHost(ctx, id); err != nil {
			return err
		}
		var err error
		if out.Signals, err = tx.ListSignals(ctx, id, "", since, maxListRows); err != nil {
			return err
		}
		out.Decisions, err = tx.ListDecisions(ctx, id, "", since, maxListRows)
		return err
	})
	return out, err
}

// ListIncidents lista incidentes con filtros opcionales.
func (s *Services) ListIncidents(ctx context.Context, a Actor, status, hostID string) ([]domain.Incident, error) {
	if err := require(a, domain.PermRead); err != nil {
		return nil, err
	}
	f := ports.IncidentFilter{Status: domain.IncidentStatus(status), HostID: domain.NormalizeID(hostID), Limit: 500}
	if status != "" && !f.Status.Valid() {
		return nil, domain.Errf(domain.CodeValidation, "status inválido")
	}
	if f.HostID != "" && !domain.IsUUID(f.HostID) {
		return nil, domain.Errf(domain.CodeValidation, "host_id inválido")
	}
	var out []domain.Incident
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		out, err = tx.ListIncidents(ctx, f)
		return err
	})
	return out, err
}

// IncidentDetail es un incidente con su línea de tiempo y evidencia.
type IncidentDetail struct {
	Incident  domain.Incident
	Events    []domain.IncidentEvent
	Decisions []domain.DecisionRecord
	Signals   []domain.SignalRecord
}

// GetIncident devuelve el detalle de un incidente.
func (s *Services) GetIncident(ctx context.Context, a Actor, id string) (IncidentDetail, error) {
	if err := require(a, domain.PermRead); err != nil {
		return IncidentDetail{}, err
	}
	if !domain.IsUUID(id) {
		return IncidentDetail{}, domain.ErrNotFound
	}
	var out IncidentDetail
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		if out.Incident, err = tx.GetIncident(ctx, id); err != nil {
			return err
		}
		if out.Events, err = tx.ListIncidentEvents(ctx, id); err != nil {
			return err
		}
		since := out.Incident.OpenedAt.Add(-(RetentionDays) * 24 * time.Hour)
		if out.Decisions, err = tx.ListDecisions(ctx, "", id, since, maxListRows); err != nil {
			return err
		}
		out.Signals, err = tx.ListSignals(ctx, "", id, since, maxListRows)
		return err
	})
	return out, err
}

// AllowlistSuggestion es lo que la consola propone agregar tras un falso positivo.
type AllowlistSuggestion struct {
	Kind       shieldv1.AllowlistKind `json:"kind"`
	SHA256     string                 `json:"sha256,omitempty"`
	Signer     string                 `json:"signer,omitempty"`
	PathPrefix string                 `json:"path_prefix,omitempty"`
	HostID     string                 `json:"host_id,omitempty"`
	Image      string                 `json:"image,omitempty"`
	Reason     string                 `json:"reason"`
}

// suggestAllowlist busca el proceso atribuido en la evidencia del incidente:
// si está firmado, propone firmante + carpeta del ejecutable; si no, su hash.
func suggestAllowlist(inc domain.Incident, sigs []domain.SignalRecord, decs []domain.DecisionRecord) *AllowlistSuggestion {
	image := ""
	for _, d := range decs {
		if d.AttributedImage != "" {
			image = d.AttributedImage
			break
		}
	}
	var best *domain.SignalRecord
	for i := range sigs {
		sg := &sigs[i]
		if sg.Image == "" || (sg.ImageSHA256 == "" && sg.Signer == "") {
			continue
		}
		if image == "" || strings.EqualFold(sg.Image, image) {
			best = sg
			break
		}
	}
	if best == nil {
		return nil
	}
	reason := "falso positivo del incidente " + inc.ID
	if best.Signer != "" {
		dir := winDir(best.Image)
		if dir != "" {
			return &AllowlistSuggestion{Kind: shieldv1.AllowSigner, Signer: best.Signer, PathPrefix: dir,
				HostID: inc.HostID, Image: best.Image, Reason: reason}
		}
	}
	if best.ImageSHA256 != "" {
		return &AllowlistSuggestion{Kind: shieldv1.AllowSHA256, SHA256: strings.ToLower(best.ImageSHA256),
			HostID: inc.HostID, Image: best.Image, Reason: reason}
	}
	return nil
}

// winDir devuelve la carpeta (con barra final) de una ruta de Windows.
func winDir(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	d := path.Dir(p)
	if d == "." || d == "/" || d == "" {
		return ""
	}
	return strings.ReplaceAll(d, "/", "\\") + "\\"
}

// StatusChange es el resultado de clasificar un incidente.
type StatusChange struct {
	Incident   domain.Incident
	Suggestion *AllowlistSuggestion
}

// ChangeIncidentStatus clasifica un incidente (analyst o superior). Al marcar
// falso positivo deja una sugerencia de allowlist en el evento de la línea
// de tiempo (data.allowlist_suggestion).
func (s *Services) ChangeIncidentStatus(ctx context.Context, a Actor, id string, to domain.IncidentStatus, note string) (StatusChange, error) {
	if err := require(a, domain.PermIncidentWrite); err != nil {
		return StatusChange{}, err
	}
	if !domain.IsUUID(id) {
		return StatusChange{}, domain.ErrNotFound
	}
	note = strings.TrimSpace(note)
	if len(note) > 4000 {
		return StatusChange{}, domain.Errf(domain.CodeValidation, "note admite hasta 4000 caracteres")
	}
	now := s.now()
	var out StatusChange
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		inc, err := tx.GetIncident(ctx, id)
		if err != nil {
			return err
		}
		from := inc.Status
		if err := domain.ManualTransition(&inc, to, now); err != nil {
			return err
		}
		if err := tx.UpdateIncident(ctx, inc); err != nil {
			if e, ok := domain.AsError(err); ok && e.Code == domain.CodeConflict {
				return domain.Errf(domain.CodeConflict, "el host ya tiene otro incidente activo")
			}
			return err
		}
		data := map[string]any{"from": from, "to": to}
		if note != "" {
			data["note"] = note
		}
		if to == domain.StatusFalsePositive {
			sigs, err := tx.ListSignals(ctx, "", id, inc.OpenedAt.Add(-RetentionDays*24*time.Hour), maxListRows)
			if err != nil {
				return err
			}
			decs, err := tx.ListDecisions(ctx, "", id, inc.OpenedAt.Add(-RetentionDays*24*time.Hour), maxListRows)
			if err != nil {
				return err
			}
			if sug := suggestAllowlist(inc, sigs, decs); sug != nil {
				out.Suggestion = sug
				data["allowlist_suggestion"] = sug
			}
		}
		msg := "estado: " + string(from) + " → " + string(to)
		if note != "" {
			msg += ". " + truncate(note, 500)
		}
		if err := tx.AddIncidentEvent(ctx, domain.IncidentEvent{ID: domain.NewID(), IncidentID: id, TS: now,
			Kind: domain.IncEventStatusChanged, ActorID: a.UserID, Actor: a.Email, Message: msg, Data: mustJSON(data)}); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, &a, "incident_status_changed", "incident:"+id, data); err != nil {
			return err
		}
		out.Incident = inc
		return nil
	})
	return out, err
}

// AddComment agrega un comentario a la línea de tiempo (analyst o superior).
func (s *Services) AddComment(ctx context.Context, a Actor, id, text string) (domain.IncidentEvent, error) {
	if err := require(a, domain.PermIncidentWrite); err != nil {
		return domain.IncidentEvent{}, err
	}
	if !domain.IsUUID(id) {
		return domain.IncidentEvent{}, domain.ErrNotFound
	}
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 4000 {
		return domain.IncidentEvent{}, domain.Errf(domain.CodeValidation, "text es obligatorio (hasta 4000 caracteres)")
	}
	ev := domain.IncidentEvent{ID: domain.NewID(), IncidentID: id, TS: s.now(), Kind: domain.IncEventComment,
		ActorID: a.UserID, Actor: a.Email, Message: text}
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		if _, err := tx.GetIncident(ctx, id); err != nil {
			return err
		}
		if err := tx.AddIncidentEvent(ctx, ev); err != nil {
			return err
		}
		return s.audit(ctx, tx, &a, "incident_comment", "incident:"+id, map[string]string{"event_id": ev.ID})
	})
	return ev, err
}

// ListAlerts lista las alertas del tenant.
func (s *Services) ListAlerts(ctx context.Context, a Actor) ([]domain.Alert, error) {
	if err := require(a, domain.PermRead); err != nil {
		return nil, err
	}
	var out []domain.Alert
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		out, err = tx.ListAlerts(ctx, 500)
		return err
	})
	return out, err
}

// AckAlert marca una alerta como leída (analyst o superior).
func (s *Services) AckAlert(ctx context.Context, a Actor, id string) error {
	if err := require(a, domain.PermIncidentWrite); err != nil {
		return err
	}
	if !domain.IsUUID(id) {
		return domain.ErrNotFound
	}
	return s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		ok, err := tx.AckAlert(ctx, id, a.UserID, s.now())
		if err != nil {
			return err
		}
		if !ok {
			return domain.ErrNotFound
		}
		return s.audit(ctx, tx, &a, "alert_acknowledged", "alert:"+id, nil)
	})
}

// AuditView son las últimas entradas y el resultado de verificar la cadena
// completa del tenant.
type AuditView struct {
	Entries []domain.AuditEntry
	ChainOK bool
}

// ListAudit devuelve la auditoría del tenant (owner o platform_admin).
func (s *Services) ListAudit(ctx context.Context, a Actor, limit int) (AuditView, error) {
	if err := require(a, domain.PermReadAudit); err != nil {
		return AuditView{}, err
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	var out AuditView
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		if out.Entries, err = tx.ListAudit(ctx, limit); err != nil {
			return err
		}
		chain, err := tx.AuditChain(ctx)
		if err != nil {
			return err
		}
		out.ChainOK = domain.VerifyAuditChain(chain) < 0
		return nil
	})
	return out, err
}
