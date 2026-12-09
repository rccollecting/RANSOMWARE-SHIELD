package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"

	"ransomware-shield/server/internal/keyring"
)

// Certificate lifetimes. Agent certs are renewed at 2/3 of their life (design 5.4).
const (
	AgentCertLifetime   = 30 * 24 * time.Hour
	IssuingCALifetime   = 5 * 365 * 24 * time.Hour
	RootCALifetime      = 10 * 365 * 24 * time.Hour
	clockSkewAllowance  = time.Minute
	identityURIPrefix   = "urn:shield:tenant:"
	identityURIAgentSep = ":agent:"
)

// ErrRevoked is returned for a certificate whose serial is on the revocation list.
var ErrRevoked = errors.New("pki: certificate revoked")

// CA is a certificate authority with its private key (ECDSA P-256).
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewRootCA creates the self-signed platform root.
func NewRootCA(now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl, err := caTemplate("Shield Platform Root CA", now, RootCALifetime, 1)
	if err != nil {
		return nil, err
	}
	return selfSigned(tmpl, key)
}

// NewIssuingCA creates the online CA that signs agent certificates. It is a
// different key from the root and cannot create sub CAs (path length 0).
func NewIssuingCA(root *CA, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl, err := caTemplate("Shield Agent Issuing CA", now, IssuingCALifetime, 0)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root.Cert, &key.PublicKey, root.Key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

func selfSigned(tmpl *x509.Certificate, key *ecdsa.PrivateKey) (*CA, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

func caTemplate(cn string, now time.Time, life time.Duration, pathLen int) (*x509.Certificate, error) {
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Shield"}},
		NotBefore:             now.Add(-clockSkewAllowance),
		NotAfter:              now.Add(life),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            pathLen,
		MaxPathLenZero:        pathLen == 0,
	}, nil
}

// IssueAgentCert signs a client-auth certificate for the agent's public key.
// The identity travels in a single SAN URI: urn:shield:tenant:<t>:agent:<a>.
func (c *CA) IssueAgentCert(tenantID, agentID string, pub *ecdsa.PublicKey, now time.Time) ([]byte, error) {
	if !validIdentityPart(tenantID) || !validIdentityPart(agentID) {
		return nil, fmt.Errorf("pki: invalid tenant or agent id")
	}
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, errors.New("pki: agent key must be ECDSA P-256")
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	uri, err := url.Parse(identityURIPrefix + tenantID + identityURIAgentSep + agentID)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: agentID},
		NotBefore:             now.Add(-clockSkewAllowance),
		NotAfter:              now.Add(AgentCertLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{uri},
	}
	return x509.CreateCertificate(rand.Reader, tmpl, c.Cert, pub, c.Key)
}

// validIdentityPart keeps ids to a charset that cannot break out of the URN.
func validIdentityPart(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return true
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// SealKey returns the CA private key encrypted under the master key.
func (c *CA) SealKey(master *keyring.Ring, purpose Purpose) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(c.Key)
	if err != nil {
		return nil, err
	}
	return SealKey(master, purpose, "", der)
}

// LoadCA rebuilds a CA from its DER certificate and sealed private key.
func LoadCA(certDER, sealedKey []byte, master *keyring.Ring, purpose Purpose) (*CA, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	der, err := OpenKey(master, purpose, "", sealedKey)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, errors.New("pki: sealed CA key is not an EC key")
	}
	return &CA{Cert: cert, Key: key}, nil
}

// Revocations is the set of revoked certificate serials.
type Revocations interface {
	IsRevoked(serial *big.Int) bool
}

// MemoryRevocations is a thread-safe in-memory revocation list.
type MemoryRevocations struct {
	mu      sync.RWMutex
	serials map[string]struct{}
}

// NewRevocations returns an empty list.
func NewRevocations() *MemoryRevocations {
	return &MemoryRevocations{serials: map[string]struct{}{}}
}

// Revoke adds a serial.
func (m *MemoryRevocations) Revoke(serial *big.Int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serials[serial.String()] = struct{}{}
}

// IsRevoked reports whether the serial was revoked.
func (m *MemoryRevocations) IsRevoked(serial *big.Int) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.serials[serial.String()]
	return ok
}

// Identity is what a valid agent certificate proves.
type Identity struct {
	TenantID string
	AgentID  string
	Serial   *big.Int
}

// Verifier validates agent certificates against the platform chain.
type Verifier struct {
	roots, intermediates *x509.CertPool
	revoked              Revocations
}

// NewVerifier trusts root and issuing. revoked may be nil (nothing revoked).
func NewVerifier(root, issuing *x509.Certificate, revoked Revocations) *Verifier {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	inter.AddCert(issuing)
	return &Verifier{roots: roots, intermediates: inter, revoked: revoked}
}

// Verify checks chain, validity at now, client-auth usage, revocation, and
// extracts the identity from the SAN URI. CA certificates are never identities.
func (v *Verifier) Verify(der []byte, now time.Time) (Identity, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Identity{}, fmt.Errorf("pki: parse certificate: %w", err)
	}
	if cert.IsCA {
		return Identity{}, errors.New("pki: CA certificate is not an agent identity")
	}
	_, err = cert.Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: v.intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return Identity{}, fmt.Errorf("pki: verify certificate: %w", err)
	}
	if v.revoked != nil && v.revoked.IsRevoked(cert.SerialNumber) {
		return Identity{}, ErrRevoked
	}
	if len(cert.URIs) != 1 {
		return Identity{}, errors.New("pki: certificate needs exactly one SAN URI")
	}
	tenant, agent, ok := parseIdentityURI(cert.URIs[0].String())
	if !ok {
		return Identity{}, errors.New("pki: malformed identity URI")
	}
	return Identity{TenantID: tenant, AgentID: agent, Serial: cert.SerialNumber}, nil
}

func parseIdentityURI(s string) (tenant, agent string, ok bool) {
	rest, found := strings.CutPrefix(s, identityURIPrefix)
	if !found {
		return "", "", false
	}
	tenant, agent, found = strings.Cut(rest, identityURIAgentSep)
	if !found || !validIdentityPart(tenant) || !validIdentityPart(agent) {
		return "", "", false
	}
	return tenant, agent, true
}
