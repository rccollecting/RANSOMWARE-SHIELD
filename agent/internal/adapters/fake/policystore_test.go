package fake_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/fake"
	"ransomware-shield/agent/internal/domain"
)

var now = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func signedPolicy(t *testing.T, priv ed25519.PrivateKey, seq int64, mutate func(*domain.PolicyDoc)) []byte {
	t.Helper()
	d := domain.DefaultPolicyDoc()
	d.Version = seq
	if mutate != nil {
		mutate(&d)
	}
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(domain.EnvelopePayload{
		Kind: domain.KindPolicy, TenantID: "t1", Target: "*", Seq: seq,
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), Body: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(domain.Envelope{
		Payload: payload,
		Sigs:    []domain.Signature{{Kid: "k1", Sig: ed25519.Sign(priv, payload)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPolicyStoreApplyDelegatesToApplyPolicy(t *testing.T) {
	t.Parallel()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trust := domain.Trust{TenantID: "t1", AgentID: "a1", Keys: map[string]ed25519.PublicKey{"k1": pub}}
	store := fake.NewPolicyStore(trust, domain.DefaultPolicyDoc())
	store.SetNow(now)

	// A violating policy with a valid signature is refused and changes nothing.
	bad := signedPolicy(t, priv, 5, func(d *domain.PolicyDoc) { d.Thresholds.High = 10 })
	if err := store.Apply(bad); !errors.Is(err, domain.ErrGuardrail) {
		t.Fatalf("got %v, want ErrGuardrail", err)
	}
	if store.Current().Version != 0 || store.Seq() != 0 {
		t.Fatalf("rejected policy leaked into the store: %+v seq=%d", store.Current(), store.Seq())
	}

	// A compliant one is applied and advances the anti-replay seq.
	good := signedPolicy(t, priv, 6, func(d *domain.PolicyDoc) { d.Mode = "enforce" })
	if err := store.Apply(good); err != nil {
		t.Fatalf("compliant policy refused: %v", err)
	}
	if store.Current().Version != 6 || store.Current().Mode != "enforce" || store.Seq() != 6 {
		t.Errorf("policy not applied: %+v seq=%d", store.Current(), store.Seq())
	}

	// Replaying an older seq is refused.
	old := signedPolicy(t, priv, 5, nil)
	if err := store.Apply(old); !errors.Is(err, domain.ErrReplay) {
		t.Fatalf("got %v, want ErrReplay", err)
	}
}
