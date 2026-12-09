package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"ransomware-shield/server/internal/keyring"
)

// kidBytes is how much of the public key hash the kid keeps.
const kidBytes = 8

// SignedPayload is the content of an envelope (design 4.6). Its JSON is the
// contract with the agent: field names must match agent/internal/domain.
type SignedPayload struct {
	Kind      string          `json:"kind"`
	TenantID  string          `json:"tenant_id"`
	Target    string          `json:"target"` // agent id or "*"
	Seq       int64           `json:"seq"`
	IssuedAt  time.Time       `json:"issued_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	Body      json.RawMessage `json:"body,omitempty"`
}

type envelope struct {
	Payload []byte      `json:"payload"`
	Sigs    []signature `json:"sigs"`
}

type signature struct {
	Kid string `json:"kid"`
	Sig []byte `json:"sig"`
}

// TenantKey is a tenant's Ed25519 signing key. The agent pins the public key
// at enrollment and finds it by kid.
type TenantKey struct {
	priv ed25519.PrivateKey
}

// GenerateTenantKey creates a fresh signing key.
func GenerateTenantKey() (*TenantKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &TenantKey{priv: priv}, nil
}

// KidOf derives the key id from a public key.
func KidOf(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "k-" + hex.EncodeToString(h[:kidBytes])
}

// Public returns the verification key.
func (k *TenantKey) Public() ed25519.PublicKey {
	return k.priv.Public().(ed25519.PublicKey)
}

// Kid returns the key id.
func (k *TenantKey) Kid() string { return KidOf(k.Public()) }

// Sign wraps p in the wire envelope {payload, sigs[]} with one signature over
// the exact payload bytes (the MVP signs with a single key).
func (k *TenantKey) Sign(p SignedPayload) ([]byte, error) {
	payload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{
		Payload: payload,
		Sigs:    []signature{{Kid: k.Kid(), Sig: ed25519.Sign(k.priv, payload)}},
	})
}

// Seal encrypts the private key for storage, bound to the tenant.
func (k *TenantKey) Seal(master *keyring.Ring, tenantID string) ([]byte, error) {
	return SealKey(master, PurposeTenantSigning, tenantID, k.priv.Seed())
}

// LoadTenantKey decrypts a Seal result. It fails for any other tenant id.
func LoadTenantKey(master *keyring.Ring, tenantID string, sealed []byte) (*TenantKey, error) {
	seed, err := OpenKey(master, PurposeTenantSigning, tenantID, sealed)
	if err != nil {
		return nil, err
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("pki: sealed tenant key has the wrong size")
	}
	return &TenantKey{priv: ed25519.NewKeyFromSeed(seed)}, nil
}
