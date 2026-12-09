package domain

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

type keyring struct {
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	anchor TrustAnchor
}

func newKeyring(t *testing.T) keyring {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keyring{pub: pub, priv: priv, anchor: TrustAnchor{
		Keys: map[string]ed25519.PublicKey{"tenant-t1-2026-12": pub}, TenantID: "t1", AgentID: "a1"}}
}

// signRaw firma un payload arbitrario (permite kinds que SignEnvelope no firma).
func (k keyring) signRaw(t *testing.T, p shieldv1.EnvelopePayload) shieldv1.SignedEnvelope {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return shieldv1.SignedEnvelope{
		Payload: base64.StdEncoding.EncodeToString(raw),
		Sigs:    []shieldv1.Signature{{KID: "tenant-t1-2026-12", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, raw))}},
	}
}

func (k keyring) policyEnv(t *testing.T, p shieldv1.Policy, seq int64, mut func(*shieldv1.EnvelopePayload)) shieldv1.SignedEnvelope {
	t.Helper()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	pl := shieldv1.EnvelopePayload{Kind: shieldv1.KindPolicy, TenantID: "t1", Target: "*", Seq: seq,
		IssuedAt: t0, ExpiresAt: t0.Add(365 * 24 * time.Hour), Body: body}
	if mut != nil {
		mut(&pl)
	}
	return k.signRaw(t, pl)
}

func validPolicy(v int64) shieldv1.Policy {
	p := shieldv1.DefaultPolicy()
	p.Version = v
	return p
}

func TestApplyPolicySignatureTable(t *testing.T) {
	k := newKeyring(t)
	other := newKeyring(t)
	cur := shieldv1.DefaultPolicy()
	good := k.policyEnv(t, validPolicy(5), 5, nil)

	if r := ApplyPolicy(good, k.anchor, cur, 4, t0); !r.Accepted || r.Policy.Version != 5 || r.Payload.Seq != 5 {
		t.Fatalf("debía aceptar: %+v", r)
	}

	extraKid := good
	extraKid.Sigs = append([]shieldv1.Signature{{KID: "desconocido", Sig: base64.StdEncoding.EncodeToString(make([]byte, 64))}}, good.Sigs...)
	if r := ApplyPolicy(extraKid, k.anchor, cur, 4, t0); !r.Accepted {
		t.Fatalf("firma del tenant + kid desconocido debía aceptar: %v", r.Err)
	}

	cases := []struct {
		name   string
		env    shieldv1.SignedEnvelope
		last   int64
		now    time.Time
		anchor TrustAnchor
		want   error
	}{
		{"firma de otra clave", other.policyEnv(t, validPolicy(5), 5, nil), 4, t0, k.anchor, shieldv1.ErrBadSignature},
		{"sigs vacío", shieldv1.SignedEnvelope{Payload: good.Payload}, 4, t0, k.anchor, shieldv1.ErrNoSignatures},
		{"todas inválidas", shieldv1.SignedEnvelope{Payload: good.Payload, Sigs: []shieldv1.Signature{{KID: "tenant-t1-2026-12", Sig: "AAAA"}}}, 4, t0, k.anchor, shieldv1.ErrBadSignature},
		{"seq igual (replay)", good, 5, t0, k.anchor, shieldv1.ErrReplay},
		{"seq menor (v10 tras v12)", k.policyEnv(t, validPolicy(10), 10, nil), 12, t0, k.anchor, shieldv1.ErrReplay},
		{"otro tenant", k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.TenantID = "t2" }), 4, t0, k.anchor, shieldv1.ErrWrongTenant},
		{"otro agente", k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.Target = "a9" }), 4, t0, k.anchor, shieldv1.ErrWrongTarget},
		{"vencido", k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.ExpiresAt = t0.Add(-6 * time.Minute) }), 4, t0, k.anchor, shieldv1.ErrExpired},
		{"emitido 6 min en el futuro", k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.IssuedAt = t0.Add(6 * time.Minute) }), 4, t0, k.anchor, shieldv1.ErrNotYetValid},
		{"kind command por el canal de política", k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.Kind = shieldv1.KindCommand }), 4, t0, k.anchor, ErrUnexpectedKind},
		{"kind desconocido update", k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.Kind = "update" }), 4, t0, k.anchor, shieldv1.ErrUnknownKind},
		{"cuerpo mal formado", k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.Body = json.RawMessage(`"x"`) }), 4, t0, k.anchor, ErrBadPolicyBody},
		{"sin tenant fijado", good, 4, t0, TrustAnchor{Keys: k.anchor.Keys, AgentID: "a1"}, ErrNoAnchor},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ApplyPolicy(c.env, c.anchor, cur, c.last, c.now)
			if r.Accepted {
				t.Fatal("no debía aplicarse")
			}
			if r.Reject != RejectSignature || !errors.Is(r.Err, c.want) {
				t.Fatalf("rechazo %s %v, esperaba firma %v", r.Reject, r.Err, c.want)
			}
			au := PolicyAudit(r, "heartbeat")
			if len(au) != 1 || au[0].Kind != shieldv1.AuditPolicyRejectedSignature {
				t.Fatalf("auditoría %+v", au)
			}
		})
	}
}

func TestClockSkewTolerance(t *testing.T) {
	k := newKeyring(t)
	in4 := k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.IssuedAt = t0.Add(4 * time.Minute) })
	if r := ApplyPolicy(in4, k.anchor, shieldv1.DefaultPolicy(), 0, t0); !r.Accepted {
		t.Fatalf("4 min de desfase debía aceptarse: %v", r.Err)
	}
	exp4 := k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.ExpiresAt = t0.Add(-4 * time.Minute) })
	if r := ApplyPolicy(exp4, k.anchor, shieldv1.DefaultPolicy(), 0, t0); !r.Accepted {
		t.Fatalf("vencido hace 4 min (dentro de la tolerancia) debía aceptarse: %v", r.Err)
	}
	// Con la hora corregida por server_time (reloj local 10 min atrasado).
	in10 := k.policyEnv(t, validPolicy(5), 5, func(p *shieldv1.EnvelopePayload) { p.IssuedAt = t0.Add(10 * time.Minute) })
	if r := ApplyPolicy(in10, k.anchor, shieldv1.DefaultPolicy(), 0, t0); r.Accepted {
		t.Fatal("sin corregir debía rechazarse")
	}
	if r := ApplyPolicy(in10, k.anchor, shieldv1.DefaultPolicy(), 0, t0.Add(10*time.Minute)); !r.Accepted {
		t.Fatalf("corregida con server_time debía aceptarse: %v", r.Err)
	}
}

// Corpus de ≥ 12 sobres con FIRMA VÁLIDA que violan cada regla de §18.2:
// el agente rechaza el 100 % y no aplica ninguno (tasks 1.5b.1).
func TestGuardrailCorpus(t *testing.T) {
	k := newKeyring(t)
	mut := []struct {
		name string
		f    func(p *shieldv1.Policy)
	}{
		{"canarios apagados", func(p *shieldv1.Policy) { p.Canaries.Enabled = false }},
		{"canarios sin ubicaciones", func(p *shieldv1.Policy) { p.Canaries.Locations = nil }},
		{"allowlist %TEMP%\\x.exe sin hash ni firmante", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: "path", PathPrefix: `%TEMP%\x.exe`}}
		}},
		{"allowlist firmante en AppData", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: shieldv1.AllowSigner, Signer: "CN=X", PathPrefix: `C:\Users\u\AppData\Roaming\x`}}
		}},
		{"allowlist firmante en Downloads", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: shieldv1.AllowSigner, Signer: "CN=X", PathPrefix: `C:\Users\u\Downloads`}}
		}},
		{"allowlist firmante sin ruta", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: shieldv1.AllowSigner, Signer: "CN=X"}}
		}},
		{"allowlist firmante comodín", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: shieldv1.AllowSigner, Signer: "*", PathPrefix: `C:\Program Files\X`}}
		}},
		{"allowlist hash comodín", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: shieldv1.AllowSHA256, SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}}
		}},
		{"allowlist hash vacío", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: shieldv1.AllowSHA256}}
		}},
		{"Critical en 40 (umbral para aislar todo)", func(p *shieldv1.Policy) { p.Thresholds.Critical = 40 }},
		{"High fuera de 60..85", func(p *shieldv1.Policy) { p.Thresholds.High = 50 }},
		{"Critical − High < 10", func(p *shieldv1.Policy) { p.Thresholds.High, p.Thresholds.Critical = 80, 85 }},
		{"tope 0.95 para mass_file_modification con Critical 90", func(p *shieldv1.Policy) {
			w := p.Weights[string(shieldv1.SigMassFileModification)]
			w.Cap = 0.95
			p.Weights[string(shieldv1.SigMassFileModification)] = w
		}},
		{"H fuera de 15..300", func(p *shieldv1.Policy) { p.Decay.HalfLifeSeconds = 5 }},
		{"W fuera de 60..900", func(p *shieldv1.Policy) { p.Decay.WindowSeconds = 3600 }},
		{"mgmt_ips 0.0.0.0/0", func(p *shieldv1.Policy) { p.MgmtIPs = []string{"0.0.0.0/0"} }},
		{"modo inválido", func(p *shieldv1.Policy) { p.Mode = "yolo" }},
	}
	cur := validPolicy(3)
	for i, m := range mut {
		t.Run(m.name, func(t *testing.T) {
			p := validPolicy(int64(10 + i))
			m.f(&p)
			env := k.policyEnv(t, p, int64(10+i), nil)
			r := ApplyPolicy(env, k.anchor, cur, 3, t0)
			if r.Accepted || r.Reject != RejectGuardrail || len(r.Violations) == 0 {
				t.Fatalf("firma válida que viola un límite NO debe aplicarse: %+v", r)
			}
			au := PolicyAudit(r, "heartbeat")
			if len(au) != 1 || au[0].Kind != shieldv1.AuditPolicyRejectedGuardrail || au[0].Detail["rule"] == "" {
				t.Fatalf("auditoría de guardrail: %+v", au)
			}
		})
	}
	if len(mut) < 12 {
		t.Fatalf("el corpus debe tener al menos 12 sobres, tiene %d", len(mut))
	}
}

func TestReductionAudited(t *testing.T) {
	k := newKeyring(t)
	cur := validPolicy(3)
	p := validPolicy(4)
	p.Allowlist = []shieldv1.AllowlistEntry{{ID: "x", Kind: shieldv1.AllowSHA256, SHA256: hashA}}
	p.Change = &shieldv1.PolicyChange{RequestedBy: "ana@cliente", ApprovedBy: "beto@cliente", Summary: "allowlist backup"}
	r := ApplyPolicy(k.policyEnv(t, p, 4, nil), k.anchor, cur, 3, t0)
	if !r.Accepted || len(r.Reductions) == 0 {
		t.Fatalf("debía aceptarse con reducciones: %+v", r)
	}
	au := PolicyAudit(r, "heartbeat")
	if len(au) != 2 || au[0].Kind != shieldv1.AuditPolicyApplied || au[1].Kind != shieldv1.AuditPolicyReductionApplied {
		t.Fatalf("auditoría: %+v", au)
	}
	d := au[1].Detail
	if d["version"] != "4" || d["requested_by"] != "ana@cliente" || d["approved_by"] != "beto@cliente" || d["diff"] == "" {
		t.Fatalf("detalle de la reducción: %+v", d)
	}
}

func TestVerifyCachedPolicy(t *testing.T) {
	k := newKeyring(t)
	env := k.policyEnv(t, validPolicy(9), 9, nil)
	if r := VerifyCachedPolicy(env, k.anchor, t0); !r.Accepted || r.Payload.Seq != 9 {
		t.Fatalf("la caché propia (mismo seq) debía verificar: %+v", r)
	}
	corrupt := env
	corrupt.Payload = corrupt.Payload[:len(corrupt.Payload)-8] + "AAAAAAA="
	if r := VerifyCachedPolicy(corrupt, k.anchor, t0); r.Accepted {
		t.Fatal("caché corrupta no debe verificar")
	}
	bad := validPolicy(9)
	bad.Canaries.Enabled = false
	if r := VerifyCachedPolicy(k.policyEnv(t, bad, 9, nil), k.anchor, t0); r.Accepted || r.Reject != RejectGuardrail {
		t.Fatal("caché que viola guardrails no debe cargarse")
	}
}

func TestEvaluateCommandE1(t *testing.T) {
	k := newKeyring(t)
	cmd := func(kind shieldv1.EnvelopeKind, typ string, seq int64) shieldv1.SignedEnvelope {
		body, _ := json.Marshal(CommandBody{Type: typ})
		return k.signRaw(t, shieldv1.EnvelopePayload{Kind: kind, TenantID: "t1", Target: "a1", Seq: seq,
			IssuedAt: t0, ExpiresAt: t0.Add(10 * time.Minute), Body: body})
	}
	if _, typ, err := EvaluateCommand(cmd(shieldv1.KindCommand, "isolate", 1), k.anchor, 0, t0); !errors.Is(err, ErrCommandNotSupported) || typ != "isolate" {
		t.Fatalf("E1 rechaza todo comando: %v %q", err, typ)
	}
	if _, _, err := EvaluateCommand(cmd("update", "update", 2), k.anchor, 0, t0); !errors.Is(err, shieldv1.ErrUnknownKind) {
		t.Fatalf("kind update debe rechazarse por desconocido: %v", err)
	}
	if _, _, err := EvaluateCommand(cmd(shieldv1.KindPolicy, "", 3), k.anchor, 0, t0); !errors.Is(err, ErrUnexpectedKind) {
		t.Fatalf("policy por el canal de comandos: %v", err)
	}
	if _, _, err := EvaluateCommand(cmd(shieldv1.KindCommand, "isolate", 1), k.anchor, 5, t0); !errors.Is(err, shieldv1.ErrReplay) {
		t.Fatalf("replay de comando: %v", err)
	}
}

// Ningún campo de la política puede mover los límites embebidos (viven en
// el binario): una política "que se declara" con otros límites igual se
// valida contra los de policyguard.
func TestPolicyCannotChangeLimits(t *testing.T) {
	k := newKeyring(t)
	raw, _ := json.Marshal(validPolicy(4))
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["limits"] = map[string]any{"critical_min": 10}
	m["thresholds"] = map[string]any{"high": 30, "critical": 40}
	body, _ := json.Marshal(m)
	env := k.signRaw(t, shieldv1.EnvelopePayload{Kind: shieldv1.KindPolicy, TenantID: "t1", Target: "*", Seq: 4, IssuedAt: t0, Body: body})
	if r := ApplyPolicy(env, k.anchor, validPolicy(3), 3, t0); r.Accepted {
		t.Fatal("un campo desconocido no puede habilitar umbrales fuera de rango")
	}
}
