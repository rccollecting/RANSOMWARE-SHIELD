package domain

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// serverVector is the fixture produced by the server's pki package. The agent
// only reads it: the two sides never import each other.
type serverVector struct {
	TenantID  string          `json:"tenant_id"`
	AgentID   string          `json:"agent_id"`
	Kid       string          `json:"kid"`
	PublicKey []byte          `json:"public_key"`
	VerifyAt  time.Time       `json:"verify_at"`
	Envelope  json.RawMessage `json:"envelope"`
}

func loadServerVector(t *testing.T) serverVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "testdata", "envelope_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v serverVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestServerSignedEnvelopeVerifies(t *testing.T) {
	t.Parallel()
	v := loadServerVector(t)
	trust := Trust{TenantID: v.TenantID, AgentID: v.AgentID, Keys: map[string]ed25519.PublicKey{v.Kid: v.PublicKey}}

	p, err := VerifyEnvelope(v.Envelope, trust, 0, v.VerifyAt)
	if err != nil {
		t.Fatalf("server envelope rejected by the agent: %v", err)
	}
	if p.Kind != KindPolicy || p.Seq != 7 || p.TenantID != "t-1" || p.Target != "*" {
		t.Errorf("payload = %+v", p)
	}
	if string(p.Body) != `{"mode":"shadow"}` {
		t.Errorf("body = %s", p.Body)
	}
}

func TestServerSignedEnvelopeRejectedUnderOtherTenantOrKey(t *testing.T) {
	t.Parallel()
	v := loadServerVector(t)
	other := Trust{TenantID: "t-2", AgentID: v.AgentID, Keys: map[string]ed25519.PublicKey{v.Kid: v.PublicKey}}
	if _, err := VerifyEnvelope(v.Envelope, other, 0, v.VerifyAt); err != ErrWrongTenant {
		t.Errorf("other tenant: err = %v, want ErrWrongTenant", err)
	}
	wrongKey := Trust{TenantID: v.TenantID, AgentID: v.AgentID, Keys: map[string]ed25519.PublicKey{v.Kid: make([]byte, ed25519.PublicKeySize)}}
	if _, err := VerifyEnvelope(v.Envelope, wrongKey, 0, v.VerifyAt); err != ErrBadSignature {
		t.Errorf("wrong key: err = %v, want ErrBadSignature", err)
	}
}
