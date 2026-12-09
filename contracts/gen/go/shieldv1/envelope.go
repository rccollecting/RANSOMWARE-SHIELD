package shieldv1

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// EnvelopeKind es el tipo cerrado de contenido firmado. Un kind desconocido se
// rechaza: no existe "update" (design §18.6).
type EnvelopeKind string

const (
	KindPolicy     EnvelopeKind = "policy"
	KindCommand    EnvelopeKind = "command"
	KindKillswitch EnvelopeKind = "killswitch"
	KindIntel      EnvelopeKind = "intel"
)

// Known informa si k es un kind del contrato.
func (k EnvelopeKind) Known() bool {
	switch k {
	case KindPolicy, KindCommand, KindKillswitch, KindIntel:
		return true
	}
	return false
}

// Signature es una firma Ed25519 sobre los bytes exactos del payload.
type Signature struct {
	KID string `json:"kid"`
	Sig string `json:"sig"` // base64 estándar
}

// SignedEnvelope (design §4.6): se firman los bytes exactos del payload, así
// no hace falta canonicalizar JSON. sigs es una lista (C2).
type SignedEnvelope struct {
	Payload string      `json:"payload"` // base64 estándar del JSON de EnvelopePayload
	Sigs    []Signature `json:"sigs"`
}

// EnvelopePayload es el contenido firmado.
type EnvelopePayload struct {
	Kind      EnvelopeKind    `json:"kind"`
	TenantID  string          `json:"tenant_id"`
	Target    string          `json:"target"` // agent id o "*"
	Seq       int64           `json:"seq"`
	IssuedAt  time.Time       `json:"issued_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	Body      json.RawMessage `json:"body"`
}

// SignEnvelope serializa p y lo firma con priv bajo kid.
func SignEnvelope(p EnvelopePayload, kid string, priv ed25519.PrivateKey) (SignedEnvelope, error) {
	if !p.Kind.Known() {
		return SignedEnvelope{}, fmt.Errorf("kind desconocido %q", p.Kind)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return SignedEnvelope{}, err
	}
	sig := ed25519.Sign(priv, raw)
	return SignedEnvelope{
		Payload: base64.StdEncoding.EncodeToString(raw),
		Sigs:    []Signature{{KID: kid, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// Errores de verificación de sobres.
var (
	ErrNoSignatures   = errors.New("sobre sin firmas")
	ErrBadSignature   = errors.New("ninguna firma válida de una clave conocida")
	ErrUnknownKind    = errors.New("kind desconocido")
	ErrWrongTenant    = errors.New("sobre de otro tenant")
	ErrWrongTarget    = errors.New("sobre para otro agente")
	ErrExpired        = errors.New("sobre vencido")
	ErrNotYetValid    = errors.New("sobre emitido en el futuro")
	ErrReplay         = errors.New("seq menor o igual al último aplicado")
	ErrMalformed      = errors.New("sobre mal formado")
)

// VerifyOptions son las condiciones que exige el agente al aceptar un sobre.
type VerifyOptions struct {
	Keys       map[string]ed25519.PublicKey // kid -> clave pública fijada al enrolar
	TenantID   string
	AgentID    string
	LastSeq    int64         // último seq aplicado para este kind; se exige Seq > LastSeq
	Now        time.Time
	ClockSkew  time.Duration // tolerancia de reloj (design: ±5 min)
	SkipReplay bool          // true al re-verificar la caché propia (mismo seq)
}

// VerifyEnvelope valida firmas, kind, tenant, target, vigencia y anti-replay.
// Acepta con al menos una firma válida de una clave conocida, ignora kids
// desconocidos y rechaza una lista vacía (design §4.6).
func VerifyEnvelope(env SignedEnvelope, o VerifyOptions) (EnvelopePayload, error) {
	var p EnvelopePayload
	if len(env.Sigs) == 0 {
		return p, ErrNoSignatures
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return p, ErrMalformed
	}
	valid := false
	for _, s := range env.Sigs {
		pub, ok := o.Keys[s.KID]
		if !ok || len(pub) != ed25519.PublicKeySize {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		if ed25519.Verify(pub, raw, sig) {
			valid = true
			break
		}
	}
	if !valid {
		return p, ErrBadSignature
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, ErrMalformed
	}
	if !p.Kind.Known() {
		return p, ErrUnknownKind
	}
	if o.TenantID != "" && p.TenantID != o.TenantID {
		return p, ErrWrongTenant
	}
	if o.AgentID != "" && p.Target != "*" && p.Target != o.AgentID {
		return p, ErrWrongTarget
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	if !p.ExpiresAt.IsZero() && now.After(p.ExpiresAt.Add(o.ClockSkew)) {
		return p, ErrExpired
	}
	if p.IssuedAt.After(now.Add(o.ClockSkew)) {
		return p, ErrNotYetValid
	}
	if !o.SkipReplay && p.Seq <= o.LastSeq {
		return p, ErrReplay
	}
	return p, nil
}

// TenantKey es una clave pública Ed25519 de firma del tenant.
type TenantKey struct {
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"` // base64 estándar, 32 bytes
}
