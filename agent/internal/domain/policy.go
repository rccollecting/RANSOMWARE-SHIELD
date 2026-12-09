package domain

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/contracts/policyguard"
)

// TrustAnchor es la confianza fijada al enrolar: claves Ed25519 del tenant,
// tenant y agente. Nunca se toma de un sobre.
type TrustAnchor struct {
	Keys     map[string]ed25519.PublicKey
	TenantID string
	AgentID  string
}

// Errores propios del agente al verificar sobres.
var (
	ErrNoAnchor            = errors.New("sin claves, tenant o agente fijados al enrolar")
	ErrUnexpectedKind      = errors.New("kind de sobre inesperado para este canal")
	ErrBadPolicyBody       = errors.New("cuerpo de política mal formado")
	ErrBadCommandBody      = errors.New("cuerpo de comando mal formado")
	ErrCommandNotSupported = errors.New("E1 no ejecuta comandos: el agente solo observa (modo sombra)")
)

// ParseTenantKeys convierte las claves públicas del enrolamiento. Es
// estricto: una clave mal formada invalida el conjunto.
func ParseTenantKeys(keys []shieldv1.TenantKey) (map[string]ed25519.PublicKey, error) {
	out := make(map[string]ed25519.PublicKey, len(keys))
	for _, k := range keys {
		if strings.TrimSpace(k.KID) == "" {
			return nil, errors.New("clave del tenant sin kid")
		}
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("clave del tenant %q inválida", k.KID)
		}
		out[k.KID] = ed25519.PublicKey(raw)
	}
	if len(out) == 0 {
		return nil, errors.New("el enrolamiento no trajo claves del tenant")
	}
	return out, nil
}

// PolicyReject es el motivo de rechazo de una política.
type PolicyReject string

const (
	// RejectSignature cubre firma, kind, tenant, agente, vigencia, seq y formato.
	RejectSignature PolicyReject = "signature"
	// RejectGuardrail: firma válida pero viola un límite embebido (§18.2).
	RejectGuardrail PolicyReject = "guardrail"
)

// PolicyResult es el resultado puro de verificar y validar un sobre de
// política. Si no fue aceptada, el llamador conserva la vigente.
type PolicyResult struct {
	Accepted   bool
	Policy     shieldv1.Policy
	Payload    shieldv1.EnvelopePayload
	Reject     PolicyReject
	Err        error
	Violations []policyguard.Violation
	Reductions []policyguard.Reduction
}

// ApplyPolicy verifica un sobre recibido del servidor: firma con las claves
// fijadas, kind=policy, tenant, agente, vigencia con ±5 min y seq > lastSeq;
// después aplica policyguard.Validate. Una firma válida NO alcanza.
// Classify contra la vigente informa reducciones (auditoría, no barrera).
// now ya tiene que venir corregido con server_time.
func ApplyPolicy(env shieldv1.SignedEnvelope, anchor TrustAnchor, current shieldv1.Policy, lastSeq int64, now time.Time) PolicyResult {
	return checkPolicy(env, anchor, current, lastSeq, now, false)
}

// VerifyCachedPolicy re-verifica la política de la caché al arrancar
// (mismo seq: SkipReplay). Si falla, el llamador arranca en sombra con
// DefaultPolicy (§4.6).
func VerifyCachedPolicy(env shieldv1.SignedEnvelope, anchor TrustAnchor, now time.Time) PolicyResult {
	return checkPolicy(env, anchor, shieldv1.DefaultPolicy(), 0, now, true)
}

func checkPolicy(env shieldv1.SignedEnvelope, anchor TrustAnchor, current shieldv1.Policy, lastSeq int64, now time.Time, cached bool) PolicyResult {
	reject := func(r PolicyReject, err error) PolicyResult {
		return PolicyResult{Reject: r, Err: err}
	}
	if len(anchor.Keys) == 0 || anchor.TenantID == "" || anchor.AgentID == "" {
		return reject(RejectSignature, ErrNoAnchor)
	}
	payload, err := shieldv1.VerifyEnvelope(env, shieldv1.VerifyOptions{
		Keys: anchor.Keys, TenantID: anchor.TenantID, AgentID: anchor.AgentID,
		LastSeq: lastSeq, Now: now, ClockSkew: EnvelopeClockSkew, SkipReplay: cached,
	})
	if err != nil {
		r := reject(RejectSignature, err)
		r.Payload = payload
		return r
	}
	if payload.Kind != shieldv1.KindPolicy {
		r := reject(RejectSignature, fmt.Errorf("%w: %q", ErrUnexpectedKind, payload.Kind))
		r.Payload = payload
		return r
	}
	var p shieldv1.Policy
	if err := json.Unmarshal(payload.Body, &p); err != nil || p.Version <= 0 || p.Weights == nil {
		r := reject(RejectSignature, ErrBadPolicyBody)
		r.Payload = payload
		return r
	}
	if vs := policyguard.Validate(p); len(vs) > 0 {
		return PolicyResult{Reject: RejectGuardrail, Payload: payload, Policy: p, Violations: vs,
			Err: fmt.Errorf("la política viola %d límite(s) embebido(s): %s", len(vs), vs[0].String())}
	}
	return PolicyResult{
		Accepted: true, Policy: p, Payload: payload,
		Reductions: policyguard.Classify(current, p),
	}
}

// PolicyAudit arma las entradas de auditoría local de un resultado de
// política (§18.2): rechazos por firma o guardrail, aplicación y
// reducciones aceptadas. source dice de dónde vino ("enroll", "heartbeat",
// "cache").
func PolicyAudit(r PolicyResult, source string) []shieldv1.AuditEntry {
	base := map[string]string{"source": source}
	if r.Payload.Seq != 0 {
		base["seq"] = strconv.FormatInt(r.Payload.Seq, 10)
	}
	if r.Policy.Version != 0 {
		base["version"] = strconv.FormatInt(r.Policy.Version, 10)
	}
	if !r.Accepted {
		d := copyMap(base)
		if r.Err != nil {
			d["error"] = r.Err.Error()
		}
		if r.Reject == RejectGuardrail {
			rules := make([]string, 0, len(r.Violations))
			for _, v := range r.Violations {
				rules = append(rules, v.String())
			}
			if len(r.Violations) > 0 {
				d["rule"] = r.Violations[0].Rule
			}
			d["violations"] = strings.Join(rules, "; ")
			return []shieldv1.AuditEntry{{Kind: shieldv1.AuditPolicyRejectedGuardrail,
				Message: "política rechazada por guardrail embebido: se conserva la vigente", Detail: d}}
		}
		return []shieldv1.AuditEntry{{Kind: shieldv1.AuditPolicyRejectedSignature,
			Message: "política rechazada (firma, vigencia, seq o formato): se conserva la vigente", Detail: d}}
	}
	out := []shieldv1.AuditEntry{{Kind: shieldv1.AuditPolicyApplied,
		Message: fmt.Sprintf("política v%d aplicada", r.Policy.Version), Detail: copyMap(base)}}
	if len(r.Reductions) > 0 {
		d := copyMap(base)
		parts := make([]string, 0, len(r.Reductions))
		for _, rd := range r.Reductions {
			parts = append(parts, rd.Rule+": "+rd.Detail)
		}
		d["diff"] = strings.Join(parts, "; ")
		if c := r.Policy.Change; c != nil {
			d["requested_by"] = c.RequestedBy
			d["approved_by"] = c.ApprovedBy
			d["summary"] = c.Summary
		}
		out = append(out, shieldv1.AuditEntry{Kind: shieldv1.AuditPolicyReductionApplied,
			Message: fmt.Sprintf("política v%d aplicada con %d reducción(es) de protección", r.Policy.Version, len(r.Reductions)),
			Detail:  d})
	}
	return out
}

// CommandBody es el cuerpo mínimo de un comando firmado.
type CommandBody struct {
	Type string `json:"type"`
}

// EvaluateCommand verifica un sobre del canal de comandos. En E1 no hay
// ejecutor: aun bien firmado, el resultado es siempre un rechazo que se
// audita. Kinds desconocidos (por ejemplo "update") se rechazan en la
// verificación (§18.6).
func EvaluateCommand(env shieldv1.SignedEnvelope, anchor TrustAnchor, lastSeq int64, now time.Time) (shieldv1.EnvelopePayload, string, error) {
	if len(anchor.Keys) == 0 || anchor.TenantID == "" || anchor.AgentID == "" {
		return shieldv1.EnvelopePayload{}, "", ErrNoAnchor
	}
	payload, err := shieldv1.VerifyEnvelope(env, shieldv1.VerifyOptions{
		Keys: anchor.Keys, TenantID: anchor.TenantID, AgentID: anchor.AgentID,
		LastSeq: lastSeq, Now: now, ClockSkew: EnvelopeClockSkew,
	})
	if err != nil {
		return payload, "", err
	}
	if payload.Kind != shieldv1.KindCommand {
		return payload, "", fmt.Errorf("%w: %q", ErrUnexpectedKind, payload.Kind)
	}
	var body CommandBody
	if err := json.Unmarshal(payload.Body, &body); err != nil {
		return payload, "", ErrBadCommandBody
	}
	return payload, body.Type, ErrCommandNotSupported
}

func copyMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
