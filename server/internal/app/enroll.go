package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"time"
	"unicode"

	"github.com/nats-io/nkeys"

	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/keyring"
)

// Enrollment bounds.
const (
	tokenChars        = 43 // 32 random bytes in base64url without padding
	maxCSRBytes       = 4096
	maxHostnameChars  = 253
	policyEnvelopeTTL = 10 * time.Minute
	breakglassBytes   = 32
)

// EnrollStore consumes a token and creates the host atomically.
type EnrollStore interface {
	Enroll(ctx context.Context, tokenHash []byte, now time.Time, hostname, sourceIP string,
		issue func(domain.EnrollGrant) (domain.EnrollIssued, error)) error
}

// AgentEnroller serves POST /api/v1/agent/enroll: no session, the single-use
// token is the credential (design 9.4).
type AgentEnroller struct {
	Store          EnrollStore
	CA             *pki.CA           // issuing CA
	Root           *x509.Certificate // returned with the issuing cert as ca_chain
	Keys           *keyring.Ring
	Now            func() time.Time
	AgentsURL      string
	ServerIPs      []string
	IPs            *IPLimiter     // attempts per client IP; nil disables
	Tokens         *IPLimiter     // attempts per token; nil disables
	TrustedProxies []netip.Prefix // SHIELD_TRUSTED_PROXIES
}

type enrollRequest struct {
	Token    string `json:"token"`
	CSR      string `json:"csr"`
	NKeyPub  string `json:"nkey_pub"`
	Hostname string `json:"hostname"`
}

// enrollResponse is the EnrollResponse of the contract.
type enrollResponse struct {
	AgentID          string          `json:"agent_id"`
	Cert             string          `json:"cert"`
	CAChain          string          `json:"ca_chain"`
	NATSJWT          string          `json:"nats_jwt"`
	AgentsURL        string          `json:"agents_url"`
	ServerIPs        []string        `json:"server_ips"`
	TenantPubkey     []byte          `json:"tenant_pubkey"`
	TenantID         string          `json:"tenant_id"`
	TenantKid        string          `json:"tenant_kid"`
	Policy           json.RawMessage `json:"policy"`
	BreakglassSecret []byte          `json:"breakglass_secret"`
}

// invalidToken is the one answer for unknown, used, expired and malformed tokens.
func invalidToken(w http.ResponseWriter) {
	http.Error(w, "invalid token", http.StatusUnauthorized)
}

func (a *AgentEnroller) handle(w http.ResponseWriter, r *http.Request) {
	ip := clientIPOf(r, a.TrustedProxies)
	if a.IPs != nil && !a.IPs.Allow(ip) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	var in enrollRequest
	if !decode(w, r, &in) {
		return
	}
	if !validTokenShape(in.Token) {
		invalidToken(w)
		return
	}
	tokenHash := hashToken(in.Token)
	if a.Tokens != nil && !a.Tokens.Allow(hex.EncodeToString(tokenHash)) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	// Everything the client controls is validated before the token is spent.
	pub, err := parseAgentCSR(in.CSR)
	hostname, hostOK := cleanHostname(in.Hostname)
	if err != nil || !hostOK || !nkeys.IsValidPublicUserKey(in.NKeyPub) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	var out enrollResponse
	err = a.Store.Enroll(r.Context(), tokenHash, a.Now(), hostname, ip, func(g domain.EnrollGrant) (domain.EnrollIssued, error) {
		issued, resp, err := a.issue(g, pub, in.NKeyPub)
		out = resp
		return issued, err
	})
	switch {
	case errors.Is(err, domain.ErrNotFound):
		invalidToken(w)
		return
	case errors.Is(err, domain.ErrTenantNotProvisioned):
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	case err != nil:
		slog.Error("agent enroll failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// issue builds everything the agent receives. The identity in the cert and the
// JWT comes from the grant (the token row), never from the request.
func (a *AgentEnroller) issue(g domain.EnrollGrant, pub *ecdsa.PublicKey, nkeyPub string) (domain.EnrollIssued, enrollResponse, error) {
	now := a.Now()
	signer, err := pki.LoadTenantKey(a.Keys, g.TenantID, g.Keys.SigningKeyEnc)
	if err != nil {
		return domain.EnrollIssued{}, enrollResponse{}, fmt.Errorf("open tenant key: %w", err)
	}
	account, err := natsx.LoadAccount(g.Keys.NATSAccountJWT, g.Keys.NATSSeedEnc, a.Keys, g.TenantID)
	if err != nil {
		return domain.EnrollIssued{}, enrollResponse{}, fmt.Errorf("open nats account: %w", err)
	}
	certDER, err := a.CA.IssueAgentCert(g.TenantID, g.AgentID, pub, now)
	if err != nil {
		return domain.EnrollIssued{}, enrollResponse{}, fmt.Errorf("issue cert: %w", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return domain.EnrollIssued{}, enrollResponse{}, err
	}
	natsJWT, err := account.IssueAgentUser(g.AgentID, nkeyPub, now, natsx.MaxUserTTL)
	if err != nil {
		return domain.EnrollIssued{}, enrollResponse{}, fmt.Errorf("issue nats user: %w", err)
	}
	policy, err := signer.Sign(pki.SignedPayload{
		Kind: "policy", TenantID: g.TenantID, Target: g.AgentID, Seq: g.Policy.Version,
		IssuedAt: now, ExpiresAt: now.Add(policyEnvelopeTTL), Body: g.Policy.Body,
	})
	if err != nil {
		return domain.EnrollIssued{}, enrollResponse{}, fmt.Errorf("sign policy: %w", err)
	}
	secret := make([]byte, breakglassBytes)
	if _, err := rand.Read(secret); err != nil {
		return domain.EnrollIssued{}, enrollResponse{}, err
	}
	sum := sha256.Sum256(secret) // the server keeps only the hash
	issued := domain.EnrollIssued{
		CertSerial: hex.EncodeToString(cert.SerialNumber.Bytes()), NATSUserPub: nkeyPub, BreakglassHash: sum[:],
	}
	return issued, enrollResponse{
		AgentID: g.AgentID, Cert: pemCert(certDER), CAChain: pemCert(a.CA.Cert.Raw) + pemCert(a.Root.Raw),
		NATSJWT: natsJWT, AgentsURL: a.AgentsURL, ServerIPs: a.ServerIPs,
		TenantPubkey: signer.Public(), TenantID: g.TenantID, TenantKid: signer.Kid(),
		Policy: policy, BreakglassSecret: secret,
	}, nil
}

func pemCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// validTokenShape accepts only what randomToken produces. Anything else is
// answered like an unknown token.
func validTokenShape(s string) bool {
	if len(s) != tokenChars {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// parseAgentCSR returns the public key of a valid PKCS#10 request: P-256 only,
// with a good signature. Subject, SANs and extensions are ignored on purpose:
// the server writes the identity itself.
func parseAgentCSR(s string) (*ecdsa.PublicKey, error) {
	if len(s) == 0 || len(s) > maxCSRBytes {
		return nil, errors.New("bad csr size")
	}
	blk, _ := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("csr is not PEM PKCS#10")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("csr key must be ECDSA P-256")
	}
	return pub, nil
}

// cleanHostname bounds the free text the agent reports.
func cleanHostname(s string) (string, bool) {
	if s == "" {
		return "unknown", true
	}
	if len(s) > maxHostnameChars {
		return "", false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return "", false
		}
	}
	return s, true
}
