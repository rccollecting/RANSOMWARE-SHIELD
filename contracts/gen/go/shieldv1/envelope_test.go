package shieldv1

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestEnvelopeRoundTripAndRejections(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	body, _ := json.Marshal(DefaultPolicy())
	p := EnvelopePayload{Kind: KindPolicy, TenantID: "t1", Target: "*", Seq: 5, IssuedAt: now, ExpiresAt: now.Add(time.Hour), Body: body}

	env, err := SignEnvelope(p, "k1", priv)
	if err != nil {
		t.Fatal(err)
	}
	opts := VerifyOptions{Keys: map[string]ed25519.PublicKey{"k1": pub}, TenantID: "t1", AgentID: "a1", LastSeq: 4, Now: now, ClockSkew: 5 * time.Minute}
	if _, err := VerifyEnvelope(env, opts); err != nil {
		t.Fatalf("debía verificar: %v", err)
	}

	check := func(name string, env SignedEnvelope, o VerifyOptions, want error) {
		t.Helper()
		if _, err := VerifyEnvelope(env, o); !errors.Is(err, want) {
			t.Errorf("%s: esperaba %v, obtuve %v", name, want, err)
		}
	}
	o := opts
	o.LastSeq = 5
	check("replay", env, o, ErrReplay)

	o = opts
	o.TenantID = "t2"
	check("otro tenant", env, o, ErrWrongTenant)

	o = opts
	o.Now = now.Add(2 * time.Hour)
	check("vencido", env, o, ErrExpired)

	check("sin firmas", SignedEnvelope{Payload: env.Payload}, opts, ErrNoSignatures)

	bad, _ := SignEnvelope(p, "k1", otherPriv)
	check("firma de otra clave", bad, opts, ErrBadSignature)

	// kid desconocido se ignora; una firma válida alcanza.
	multi := env
	multi.Sigs = append([]Signature{{KID: "desconocido", Sig: "AAAA"}}, env.Sigs...)
	if _, err := VerifyEnvelope(multi, opts); err != nil {
		t.Errorf("con una firma válida debía aceptar: %v", err)
	}

	pt := p
	pt.Target = "a2"
	envT, _ := SignEnvelope(pt, "k1", priv)
	check("otro agente", envT, opts, ErrWrongTarget)

	if _, err := SignEnvelope(EnvelopePayload{Kind: "update"}, "k1", priv); err == nil {
		t.Error("kind update no debe firmarse")
	}
}
