package domain_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

const (
	testTenant = "tenant-1"
	testAgent  = "agent-1"
	testKid    = "tenant-1-2026-12"
)

var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

type signer struct {
	kid string
	key ed25519.PrivateKey
}

type fixture struct {
	signer signer
	trust  domain.Trust
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return pub, priv
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	pub, priv := newKey(t)
	return fixture{
		signer: signer{kid: testKid, key: priv},
		trust: domain.Trust{
			TenantID: testTenant,
			AgentID:  testAgent,
			Keys:     map[string]ed25519.PublicKey{testKid: pub},
		},
	}
}

// payload returns a valid policy payload at seq, then applies mutate.
func payload(seq int64, mutate func(*domain.EnvelopePayload)) domain.EnvelopePayload {
	p := domain.EnvelopePayload{
		Kind:      domain.KindPolicy,
		TenantID:  testTenant,
		Target:    "*",
		Seq:       seq,
		IssuedAt:  testNow.Add(-time.Minute),
		ExpiresAt: testNow.Add(10 * time.Minute),
	}
	if mutate != nil {
		mutate(&p)
	}
	return p
}

// seal marshals p and signs the exact payload bytes with every signer.
func seal(t *testing.T, p domain.EnvelopePayload, signers ...signer) []byte {
	t.Helper()
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return sealBytes(t, body, signers...)
}

func sealBytes(t *testing.T, body []byte, signers ...signer) []byte {
	t.Helper()
	env := domain.Envelope{Payload: body, Sigs: []domain.Signature{}}
	for _, s := range signers {
		env.Sigs = append(env.Sigs, domain.Signature{Kid: s.kid, Sig: ed25519.Sign(s.key, body)})
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
}

func TestVerifyAcceptsValidEnvelope(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	raw := seal(t, payload(5, nil), f.signer)
	got, err := domain.VerifyEnvelope(raw, f.trust, 4, testNow)
	if err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	if got.Seq != 5 || got.Kind != domain.KindPolicy || got.TenantID != testTenant {
		t.Errorf("unexpected payload: %+v", got)
	}
}

func TestVerifyIgnoresUnknownKidWhenTenantSignatureIsValid(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, otherKey := newKey(t)
	extra := signer{kid: "unknown-kid", key: otherKey}
	// The unknown signature goes first so the loop must skip it.
	raw := seal(t, payload(5, nil), extra, f.signer)
	if _, err := domain.VerifyEnvelope(raw, f.trust, 0, testNow); err != nil {
		t.Fatalf("envelope with extra unknown kid rejected: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	_, strangerKey := newKey(t)
	wrongKeySameKid := signer{kid: testKid, key: strangerKey}
	onlyUnknown := signer{kid: "unknown-kid", key: strangerKey}

	var env domain.Envelope
	if err := json.Unmarshal(seal(t, payload(5, nil), f.signer), &env); err != nil {
		t.Fatal(err)
	}
	env.Payload = append([]byte(nil), env.Payload...)
	env.Payload[len(env.Payload)-2] ^= 0x01 // flip a bit after signing
	tamperedRaw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		raw  []byte
		last int64
		want error
	}{
		{"no signatures", seal(t, payload(5, nil)), 0, domain.ErrNoSignatures},
		{"wrong key under the tenant kid", seal(t, payload(5, nil), wrongKeySameKid), 0, domain.ErrBadSignature},
		{"only unknown kid", seal(t, payload(5, nil), onlyUnknown), 0, domain.ErrBadSignature},
		{"payload altered after signing", tamperedRaw, 0, domain.ErrBadSignature},
		{"seq lower than last", seal(t, payload(3, nil), f.signer), 4, domain.ErrReplay},
		{"seq equal to last", seal(t, payload(4, nil), f.signer), 4, domain.ErrReplay},
		{"expired beyond tolerance", seal(t, payload(5, func(p *domain.EnvelopePayload) {
			p.ExpiresAt = testNow.Add(-6 * time.Minute)
		}), f.signer), 0, domain.ErrExpired},
		{"issued too far in the future", seal(t, payload(5, func(p *domain.EnvelopePayload) {
			p.IssuedAt = testNow.Add(6 * time.Minute)
		}), f.signer), 0, domain.ErrNotYetValid},
		{"other tenant", seal(t, payload(5, func(p *domain.EnvelopePayload) {
			p.TenantID = "tenant-2"
		}), f.signer), 0, domain.ErrWrongTenant},
		{"other target agent", seal(t, payload(5, func(p *domain.EnvelopePayload) {
			p.Target = "agent-2"
		}), f.signer), 0, domain.ErrWrongTarget},
		{"unknown kind update", seal(t, payload(5, func(p *domain.EnvelopePayload) {
			p.Kind = "update"
		}), f.signer), 0, domain.ErrUnknownKind},
		{"not json", []byte("not json"), 0, domain.ErrMalformed},
		{"payload not json", sealBytes(t, []byte("nope"), f.signer), 0, domain.ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := domain.VerifyEnvelope(tc.raw, f.trust, tc.last, testNow)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifyClockToleranceBoundary(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	cases := []struct {
		name   string
		mutate func(*domain.EnvelopePayload)
	}{
		{"expired 4 min ago still valid", func(p *domain.EnvelopePayload) { p.ExpiresAt = testNow.Add(-4 * time.Minute) }},
		{"issued 4 min ahead still valid", func(p *domain.EnvelopePayload) { p.IssuedAt = testNow.Add(4 * time.Minute) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := seal(t, payload(5, tc.mutate), f.signer)
			if _, err := domain.VerifyEnvelope(raw, f.trust, 0, testNow); err != nil {
				t.Fatalf("within tolerance but rejected: %v", err)
			}
		})
	}
}

func TestVerifyAcceptsTargetedAndBroadcast(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for _, target := range []string{"*", testAgent} {
		raw := seal(t, payload(5, func(p *domain.EnvelopePayload) { p.Target = target }), f.signer)
		if _, err := domain.VerifyEnvelope(raw, f.trust, 0, testNow); err != nil {
			t.Errorf("target %q rejected: %v", target, err)
		}
	}
}

func TestVerifyDoesNotPanicOnBadPinnedKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.trust.Keys = map[string]ed25519.PublicKey{testKid: {1, 2, 3}}
	raw := seal(t, payload(5, nil), f.signer)
	if _, err := domain.VerifyEnvelope(raw, f.trust, 0, testNow); !errors.Is(err, domain.ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}
