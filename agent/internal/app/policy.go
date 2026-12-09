package app

import (
	"log/slog"
	"sync"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Claves de estado en el store.
const (
	stateClockOffset   = "clock_offset_ns"
	stateMaxScore      = StateMaxScore
	stateLastHeartbeat = StateLastHeartbeat
	stateLastCmdSeq    = "last_command_seq"
)

// Claves de estado que lee `shield-agent status` sin el servicio.
const (
	StateMaxScore      = "max_score_24h"
	StateLastHeartbeat = "last_heartbeat"
)

// PolicyManager guarda la política vigente y aplica sobres nuevos (§4.6,
// §18.2). Implementa ports.PolicyView para los sensores.
type PolicyManager struct {
	anchor domain.TrustAnchor
	store  ports.Store
	audit  *Auditor
	clock  ports.Clock
	log    *slog.Logger

	mu           sync.RWMutex
	current      shieldv1.Policy
	appliedSeq   int64 // seq de la política aplicada (0 = defaults embebidos)
	floorSeq     int64 // anti-replay: mayor seq con firma válida conocido
	rejectedSeq  int64 // último seq rechazado (no se vuelve a pedir)
	offset       time.Duration
	usingDefault bool
	subs         []chan shieldv1.Policy
}

var _ ports.PolicyView = (*PolicyManager)(nil)

// NewPolicyManager arranca con los defaults embebidos (sombra).
func NewPolicyManager(anchor domain.TrustAnchor, st ports.Store, audit *Auditor, clock ports.Clock, log *slog.Logger) *PolicyManager {
	m := &PolicyManager{anchor: anchor, store: st, audit: audit, clock: clock, log: log,
		current: shieldv1.DefaultPolicy(), usingDefault: true}
	var ns int64
	if ok, _ := st.GetState(stateClockOffset, &ns); ok {
		m.offset = time.Duration(ns)
	}
	return m
}

// LoadCached re-verifica la política de la caché (firma con SkipReplay +
// guardrails). Si falla, se queda con DefaultPolicy en sombra y lo audita.
func (m *PolicyManager) LoadCached() {
	rec, ok, err := m.store.LoadPolicy()
	if err != nil {
		m.audit.Record(shieldv1.AuditEntry{Kind: shieldv1.AuditPolicyRejectedSignature,
			Message: "política cacheada ilegible: se arranca en sombra con los valores embebidos",
			Detail:  map[string]string{"source": "cache", "error": err.Error()}})
		return
	}
	if !ok {
		m.log.Info("sin política cacheada: valores embebidos en sombra")
		return
	}
	res := domain.VerifyCachedPolicy(rec.Envelope, m.anchor, m.Now())
	if !res.Accepted {
		for _, e := range domain.PolicyAudit(res, "cache") {
			m.audit.Record(e)
		}
		m.mu.Lock()
		// El seq solo se toma si la firma verificó (VerifyEnvelope no
		// decodifica el payload antes de validar la firma).
		if res.Payload.Seq > m.floorSeq {
			m.floorSeq = res.Payload.Seq
		}
		m.mu.Unlock()
		m.log.Warn("la política cacheada no verifica: se arranca en sombra con los valores embebidos", "err", res.Err)
		return
	}
	m.mu.Lock()
	m.current, m.appliedSeq, m.floorSeq, m.usingDefault = res.Policy, res.Payload.Seq, res.Payload.Seq, false
	m.mu.Unlock()
	m.log.Info("política cacheada verificada", "version", res.Policy.Version, "seq", res.Payload.Seq)
}

// Apply verifica y, si corresponde, aplica atómicamente un sobre nuevo.
// Un rechazo conserva la vigente, queda en la auditoría local y se reporta.
func (m *PolicyManager) Apply(env shieldv1.SignedEnvelope, source string) domain.PolicyResult {
	m.mu.RLock()
	cur, floor := m.current, m.floorSeq
	m.mu.RUnlock()

	res := domain.ApplyPolicy(env, m.anchor, cur, floor, m.Now())
	if res.Accepted {
		rec := ports.PolicyRecord{Envelope: env, Seq: res.Payload.Seq, Version: res.Policy.Version, AppliedAt: m.clock.Now()}
		if err := m.store.SavePolicy(rec); err != nil {
			// Sin caché no se aplica: al reiniciar volvería a la anterior.
			m.log.Error("no se pudo guardar la política: se conserva la vigente", "err", err)
			res.Accepted = false
			res.Reject = domain.RejectSignature
			res.Err = err
			return res
		}
		m.mu.Lock()
		m.current, m.appliedSeq, m.usingDefault = res.Policy, res.Payload.Seq, false
		if res.Payload.Seq > m.floorSeq {
			m.floorSeq = res.Payload.Seq
		}
		subs := append([]chan shieldv1.Policy(nil), m.subs...)
		m.mu.Unlock()
		for _, ch := range subs {
			select {
			case <-ch:
			default:
			}
			ch <- res.Policy
		}
	} else {
		m.mu.Lock()
		if res.Payload.Seq > m.rejectedSeq {
			m.rejectedSeq = res.Payload.Seq
		}
		m.mu.Unlock()
	}
	for _, e := range domain.PolicyAudit(res, source) {
		m.audit.Record(e)
	}
	return res
}

// ShouldFetch decide si conviene pedir la política que anuncia el heartbeat.
func (m *PolicyManager) ShouldFetch(serverSeq int64) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return serverSeq > m.appliedSeq && serverSeq > m.floorSeq && serverSeq != m.rejectedSeq
}

// MarkRejected recuerda un seq anunciado que no se pudo aplicar.
func (m *PolicyManager) MarkRejected(seq int64) {
	m.mu.Lock()
	if seq > m.rejectedSeq {
		m.rejectedSeq = seq
	}
	m.mu.Unlock()
}

// Subscribe devuelve un canal con la última política aplicada.
func (m *PolicyManager) Subscribe() <-chan shieldv1.Policy {
	ch := make(chan shieldv1.Policy, 1)
	m.mu.Lock()
	m.subs = append(m.subs, ch)
	m.mu.Unlock()
	return ch
}

// Current devuelve la política vigente.
func (m *PolicyManager) Current() shieldv1.Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current
}

// AppliedSeq devuelve el seq aplicado (0 = defaults embebidos).
func (m *PolicyManager) AppliedSeq() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.appliedSeq
}

// UsingDefault informa si rige la política embebida.
func (m *PolicyManager) UsingDefault() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.usingDefault
}

// Canaries implementa ports.PolicyView.
func (m *PolicyManager) Canaries() shieldv1.CanaryPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := m.current.Canaries
	c.Locations = append([]string(nil), c.Locations...)
	return c
}

// SetClockOffset fija la corrección de reloj (server_time − hora local).
func (m *PolicyManager) SetClockOffset(d time.Duration) {
	m.mu.Lock()
	m.offset = d
	m.mu.Unlock()
	_ = m.store.PutState(stateClockOffset, int64(d))
}

// ClockOffset devuelve la corrección de reloj vigente.
func (m *PolicyManager) ClockOffset() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.offset
}

// Now es la hora local corregida con server_time (para verificar sobres).
func (m *PolicyManager) Now() time.Time { return m.clock.Now().Add(m.ClockOffset()) }
