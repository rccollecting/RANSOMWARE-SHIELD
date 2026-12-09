package pki

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// wireEnvelope mirrors the agent's envelope shape on purpose: server and agent
// never import each other, so the contract is the JSON.
type wireEnvelope struct {
	Payload []byte `json:"payload"`
	Sigs    []struct {
		Kid string `json:"kid"`
		Sig []byte `json:"sig"`
	} `json:"sigs"`
}

func samplePayload() SignedPayload {
	return SignedPayload{
		Kind: "policy", TenantID: "t-1", Target: "*", Seq: 7,
		IssuedAt: t0, ExpiresAt: t0.Add(10 * time.Minute),
		Body: json.RawMessage(`{"mode":"shadow"}`),
	}
}

func TestSignEnvelopeVerifiesWithTenantPublicKey(t *testing.T) {
	t.Parallel()
	k, err := GenerateTenantKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.Sign(samplePayload())
	if err != nil {
		t.Fatal(err)
	}
	var env wireEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Sigs) != 1 || env.Sigs[0].Kid != k.Kid() {
		t.Fatalf("sigs = %+v, want exactly one with kid %q", env.Sigs, k.Kid())
	}
	if !ed25519.Verify(k.Public(), env.Payload, env.Sigs[0].Sig) {
		t.Fatal("signature does not verify over the exact payload bytes")
	}
	var p SignedPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Seq != 7 || p.TenantID != "t-1" || string(p.Body) != `{"mode":"shadow"}` {
		t.Errorf("payload = %+v", p)
	}
	env.Payload[0] ^= 1
	if ed25519.Verify(k.Public(), env.Payload, env.Sigs[0].Sig) {
		t.Fatal("tampered payload still verifies")
	}
}

func TestKidIsStablePerKeyAndDiffersBetweenKeys(t *testing.T) {
	t.Parallel()
	a, _ := GenerateTenantKey()
	b, _ := GenerateTenantKey()
	if a.Kid() == b.Kid() {
		t.Error("two keys share a kid")
	}
	if a.Kid() != KidOf(a.Public()) || !strings.HasPrefix(a.Kid(), "k-") {
		t.Errorf("kid = %q", a.Kid())
	}
}

func TestTenantKeySealedPerTenant(t *testing.T) {
	t.Parallel()
	mk := masterKey(t)
	k, _ := GenerateTenantKey()
	sealed, err := k.Seal(mk, "t-1")
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadTenantKey(mk, "t-1", sealed)
	if err != nil {
		t.Fatal(err)
	}
	if back.Kid() != k.Kid() {
		t.Error("loaded key has another kid")
	}
	if _, err := LoadTenantKey(mk, "t-2", sealed); err == nil {
		t.Error("tenant t-1 key loaded as tenant t-2")
	}
}

// vectorPath is the shared fixture read by the agent test too.
var vectorPath = filepath.Join("..", "..", "..", "..", "contracts", "testdata", "envelope_vector.json")

type vector struct {
	TenantID  string          `json:"tenant_id"`
	AgentID   string          `json:"agent_id"`
	Kid       string          `json:"kid"`
	PublicKey []byte          `json:"public_key"`
	VerifyAt  time.Time       `json:"verify_at"`
	Envelope  json.RawMessage `json:"envelope"`
}

// TestGenerateEnvelopeVector regenerates the shared vector. It only runs with
// SHIELD_GEN_VECTOR=1: the vector is committed and must stay stable.
func TestGenerateEnvelopeVector(t *testing.T) {
	if os.Getenv("SHIELD_GEN_VECTOR") != "1" {
		t.Skip("set SHIELD_GEN_VECTOR=1 to regenerate contracts/testdata/envelope_vector.json")
	}
	k, err := GenerateTenantKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.Sign(samplePayload())
	if err != nil {
		t.Fatal(err)
	}
	v := vector{TenantID: "t-1", AgentID: "a-1", Kid: k.Kid(), PublicKey: k.Public(), VerifyAt: t0.Add(time.Minute), Envelope: raw}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(vectorPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorPath, append(out, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestSharedVectorIsValidServerEnvelope guards the committed vector: it holds
// only a public key, the payload and its signature.
func TestSharedVectorIsValidServerEnvelope(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("shared vector missing (run once with SHIELD_GEN_VECTOR=1): %v", err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if got := KidOf(ed25519.PublicKey(v.PublicKey)); got != v.Kid {
		t.Errorf("kid %q does not match public key (%q)", v.Kid, got)
	}
	var env wireEnvelope
	if err := json.Unmarshal(v.Envelope, &env); err != nil {
		t.Fatal(err)
	}
	if len(env.Sigs) != 1 || !ed25519.Verify(v.PublicKey, env.Payload, env.Sigs[0].Sig) {
		t.Fatal("vector signature does not verify")
	}
	if len(v.PublicKey) != ed25519.PublicKeySize {
		t.Errorf("public key is %d bytes: a private key would be %d", len(v.PublicKey), ed25519.PrivateKeySize)
	}
}
