package app

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// ErrAgentAuth es la respuesta a un certificado inválido, viejo o revocado.
var ErrAgentAuth = &domain.Error{Code: domain.CodeUnauthorized, Message: "certificado de agente inválido, vencido, reemplazado o revocado"}

type agentOpts struct {
	allowPrev bool // solo /cert/renew: acepta el certificado previo
	lock      bool // SELECT ... FOR UPDATE sobre el host
}

// withAgent autentica el certificado de cliente (DER) y corre fn en la
// transacción del tenant DEL CERTIFICADO (atribución por credencial: el
// contenido del mensaje nunca elige el tenant). Re-verifica cadena, vigencia,
// SAN URI y que el serial sea el vigente del host.
func (s *Services) withAgent(ctx context.Context, der []byte, o agentOpts, fn func(ctx context.Context, tx ports.TenantTx, h domain.Host, id ports.AgentIdentity) error) error {
	if s.CA == nil {
		return ErrPKINotReady
	}
	if len(der) == 0 {
		return ErrAgentAuth
	}
	now := s.now()
	id, err := s.CA.VerifyAgentCert(der, now)
	if err != nil {
		s.Log.Warn("certificado de agente rechazado", "motivo", err.Error())
		return ErrAgentAuth
	}
	var rejected string
	err = s.Store.WithTenant(ctx, id.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var h domain.Host
		var err error
		if o.lock {
			h, err = tx.LockHost(ctx, id.AgentID)
		} else {
			h, err = tx.GetHost(ctx, id.AgentID)
		}
		if domain.IsNotFound(err) {
			rejected = "host inexistente"
			return ErrAgentAuth
		}
		if err != nil {
			return err
		}
		switch {
		case h.RevokedAt != nil:
			rejected = "host revocado"
			return ErrAgentAuth
		case id.Serial == h.CertSerial:
			if h.PrevCertSerial != "" && !o.allowPrev {
				if err := tx.ClearPrevCertSerial(ctx, h.ID); err != nil {
					return err
				}
				h.PrevCertSerial = ""
			}
		case o.allowPrev && h.PrevCertSerial != "" && id.Serial == h.PrevCertSerial:
		default:
			rejected = "certificado reemplazado o revocado"
			return ErrAgentAuth
		}
		return fn(ctx, tx, h, id)
	})
	if rejected != "" {
		s.noteRejectedAgent(ctx, id, rejected)
	}
	return err
}

// noteRejectedAgent registra el intento (spec: "queda registrado el
// intento"), como mucho una vez cada 10 min por agente para no inundar la
// cadena de auditoría.
func (s *Services) noteRejectedAgent(ctx context.Context, id ports.AgentIdentity, reason string) {
	s.Log.Warn("agente rechazado", "tenant", id.TenantID, "agente", id.AgentID, "motivo", reason)
	if !s.rejectNoter().Allow(id.TenantID + ":" + id.AgentID) {
		return
	}
	err := s.Store.WithTenant(ctx, id.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		return s.auditSystem(ctx, tx, "agent:"+id.AgentID, "agent_auth_rejected", "host:"+id.AgentID,
			map[string]string{"reason": reason, "cert_serial": id.Serial})
	})
	if err != nil {
		s.Log.Error("no se pudo auditar el rechazo del agente", "err", err)
	}
}

func (s *Services) rejectNoter() *RateLimiter {
	s.rejectOnce.Do(func() { s.rejectLimiter = NewRateLimiter(1, 10*time.Minute, s.Clock) })
	return s.rejectLimiter
}

// Heartbeat actualiza el estado del host y responde lo que hay de nuevo.
func (s *Services) Heartbeat(ctx context.Context, der []byte, req shieldv1.HeartbeatRequest) (shieldv1.HeartbeatResponse, error) {
	var resp shieldv1.HeartbeatResponse
	if err := normalizeHeartbeat(&req); err != nil {
		return resp, err
	}
	now := s.now()
	err := s.withAgent(ctx, der, agentOpts{}, func(ctx context.Context, tx ports.TenantTx, h domain.Host, _ ports.AgentIdentity) error {
		if req.Hostname == "" {
			req.Hostname = h.Hostname
		}
		wasLost, err := tx.UpdateHeartbeat(ctx, h.ID, domain.HeartbeatUpdate{HeartbeatRequest: req, At: now})
		if err != nil {
			return err
		}
		if wasLost {
			if inc, err := tx.ActiveIncidentForHost(ctx, h.ID); err == nil {
				if err := tx.AddIncidentEvent(ctx, domain.IncidentEvent{ID: domain.NewID(), IncidentID: inc.ID, TS: now,
					Kind: domain.IncEventHeartbeatLost, Message: "el host volvió a enviar heartbeat"}); err != nil {
					return err
				}
			} else if !domain.IsNotFound(err) {
				return err
			}
		}
		pol, err := tx.LatestPolicy(ctx)
		if err != nil {
			return err
		}
		pending, err := tx.CountPendingCommands(ctx, h.ID)
		if err != nil {
			return err
		}
		resp = shieldv1.HeartbeatResponse{
			ServerTime: now, PolicyVersion: pol.Version, PolicySeq: pol.Seq, KillswitchEpoch: pol.Body.KillswitchEpoch,
			PendingCmds: pending, ServerIPs: append([]string{}, s.Settings.PublicIPs...), HeartbeatSeconds: s.Settings.HeartbeatSeconds,
		}
		return nil
	})
	return resp, err
}

func normalizeHeartbeat(r *shieldv1.HeartbeatRequest) error {
	r.Hostname = strings.TrimSpace(r.Hostname)
	if len(r.Hostname) > 255 || len(r.OSVersion) > 255 || len(r.AgentVersion) > 64 || len(r.IsolationState) > 32 {
		return domain.Errf(domain.CodeValidation, "campos del heartbeat demasiado largos")
	}
	if r.ModeEffective == "" {
		r.ModeEffective = shieldv1.ModeShadow
	}
	if r.ModeEffective != shieldv1.ModeShadow && r.ModeEffective != shieldv1.ModeEnforce {
		return domain.Errf(domain.CodeValidation, "mode_effective inválido")
	}
	if r.Level == "" {
		r.Level = shieldv1.LevelNone
	}
	if !validLevel(r.Level) {
		return domain.Errf(domain.CodeValidation, "level inválido")
	}
	if r.IsolationState == "" {
		r.IsolationState = shieldv1.IsolationNone
	}
	if r.Score < 0 || r.Score > 100 || r.MaxScore24h < 0 || r.MaxScore24h > 100 || r.OutboxPending < 0 ||
		r.PolicyVersionApplied < 0 || r.PolicySeqApplied < 0 || r.KillswitchEpochApplied < 0 {
		return domain.Errf(domain.CodeValidation, "valores numéricos fuera de rango en el heartbeat")
	}
	if len(r.Sensors) > 64 || len(r.SkippedCanaryLocations) > 32 {
		return domain.Errf(domain.CodeValidation, "demasiados sensores o ubicaciones omitidas")
	}
	for k, v := range r.Sensors {
		if len(k) > 64 || len(v) > 512 {
			return domain.Errf(domain.CodeValidation, "estado de sensor demasiado largo")
		}
	}
	for _, l := range r.SkippedCanaryLocations {
		if len(l) > 512 {
			return domain.Errf(domain.CodeValidation, "ubicación omitida demasiado larga")
		}
	}
	return nil
}

func validLevel(l shieldv1.Level) bool {
	switch l {
	case shieldv1.LevelNone, shieldv1.LevelMedium, shieldv1.LevelHigh, shieldv1.LevelCritical:
		return true
	}
	return false
}

// AgentPolicy devuelve el sobre firmado de la versión vigente.
func (s *Services) AgentPolicy(ctx context.Context, der []byte) (shieldv1.SignedEnvelope, error) {
	var env shieldv1.SignedEnvelope
	err := s.withAgent(ctx, der, agentOpts{}, func(ctx context.Context, tx ports.TenantTx, _ domain.Host, _ ports.AgentIdentity) error {
		pol, err := tx.LatestPolicy(ctx)
		if err != nil {
			return err
		}
		env = pol.Envelope
		return nil
	})
	return env, err
}

// AgentCommands devuelve los comandos firmados pendientes. En E1 no hay
// comandos: siempre una lista vacía (pero el agente igual se autentica).
func (s *Services) AgentCommands(ctx context.Context, der []byte) ([]shieldv1.SignedEnvelope, error) {
	err := s.withAgent(ctx, der, agentOpts{}, func(context.Context, ports.TenantTx, domain.Host, ports.AgentIdentity) error { return nil })
	if err != nil {
		return nil, err
	}
	return []shieldv1.SignedEnvelope{}, nil
}

// RenewCert emite un certificado nuevo para el agente autenticado. El viejo
// deja de valer en cuanto el agente usa el nuevo.
func (s *Services) RenewCert(ctx context.Context, der []byte, csrPEM string) (shieldv1.CertRenewResponse, error) {
	var resp shieldv1.CertRenewResponse
	if csrPEM == "" || len(csrPEM) > 16*1024 {
		return resp, domain.Errf(domain.CodeValidation, "csr_pem es obligatorio")
	}
	now := s.now()
	err := s.withAgent(ctx, der, agentOpts{allowPrev: true, lock: true}, func(ctx context.Context, tx ports.TenantTx, h domain.Host, id ports.AgentIdentity) error {
		cert, err := s.CA.IssueAgentCert([]byte(csrPEM), id.TenantID, h.ID, now)
		if err != nil {
			return domain.Errf(domain.CodeValidation, "CSR inválido: %v", err)
		}
		if err := tx.RotateCertSerial(ctx, h.ID, cert.Serial, cert.NotAfter, id.Serial); err != nil {
			return err
		}
		resp = shieldv1.CertRenewResponse{CertPEM: string(cert.CertPEM), CAChainPEM: string(s.CA.ChainPEM())}
		return s.auditSystem(ctx, tx, "agent:"+h.ID, "agent_cert_renewed", "host:"+h.ID,
			map[string]string{"old_serial": id.Serial, "new_serial": cert.Serial, "not_after": cert.NotAfter.Format(time.RFC3339)})
	})
	return resp, err
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}
