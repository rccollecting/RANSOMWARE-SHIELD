package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	contracts "ransomware-shield/contracts/gen/go"

	"ransomware-shield/agent/internal/domain"
	"ransomware-shield/agent/internal/ports"
)

// Enrollment bounds.
const (
	defaultEnrollAttempts = 4
	defaultEnrollBackoff  = time.Second
	defaultEnrollMaxWait  = 30 * time.Second
	maxEnrollResponse     = 1 << 20
	enrollRequestTimeout  = 30 * time.Second
	defaultAgentCN        = "shield-agent"
)

// EnrollConfig is what the installer hands the agent.
type EnrollConfig struct {
	// ServerURL is SERVER_URL. It must be https.
	ServerURL string
	// CAPin is the optional SERVER_CA_PIN: a comma separated list (current
	// and backup) of SHA-256 SubjectPublicKeyInfo pins, base64 (optionally
	// "sha256/" prefixed) or hex. When set, the presented chain must verify
	// for the server hostname with a pinned certificate as trust anchor.
	// No pinned certificate in the chain, or a failed verification, fails
	// closed.
	CAPin string
	// Token is the single-use enrollment token. Enroll zeroes it.
	Token     []byte
	Hostname  string
	InstallID []byte // entropy that binds sealed blobs to this install
	// AllowInsecureHTTP lets tests talk plain http. Never set in production.
	AllowInsecureHTTP bool
	MaxAttempts       int
	BaseBackoff       time.Duration
	MaxBackoff        time.Duration
}

// EnrollRecord is everything persisted after a verified enrollment. Private
// material only appears sealed.
type EnrollRecord struct {
	AgentID          string
	TenantID         string
	TenantKid        string
	TenantPubkey     []byte
	CertPEM          string
	CAChainPEM       string
	AgentsURL        string
	ServerIPs        []string
	NatsJWT          string
	NKeyPub          string
	PolicyEnvelope   []byte
	SealedTLSKey     []byte
	SealedNKeySeed   []byte
	SealedBreakGlass []byte
}

// EnrollSink persists a verified record atomically.
type EnrollSink interface {
	Save(ctx context.Context, r EnrollRecord) error
}

// Enroller runs the enrollment flow (design 9.4).
type Enroller struct {
	Cfg    EnrollConfig
	Sealer ports.SecretSealer
	Sink   EnrollSink
	// ClearToken removes the token from the persisted config.
	ClearToken func() error
	Log        *slog.Logger
	Now        func() time.Time
	Sleep      func(ctx context.Context, d time.Duration) error
}

// Enrollment errors.
var (
	ErrServerRejected = errors.New("enroll: server rejected the request")
	ErrPinMismatch    = errors.New("enroll: server key does not match SERVER_CA_PIN")
	ErrInsecureURL    = errors.New("enroll: plain http server url refused")
	ErrServerIdentity = errors.New("enroll: server certificate chain failed verification")
	ErrBadPin         = errors.New("enroll: SERVER_CA_PIN is not a list of SHA-256 values")
	ErrBadResponse    = errors.New("enroll: malformed server response")
	errTransient      = errors.New("enroll: transient failure")
)

// SPKIPin returns the SERVER_CA_PIN value (base64 SHA-256 of the SPKI) for c.
func SPKIPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// Enroll generates the host keys, enrolls, verifies everything the server
// returned and only then seals and persists it. On any failure nothing is
// persisted. The token is wiped once the server has spent it (success or a
// definitive 4xx) and kept on network errors, 5xx and TLS failures.
func (e *Enroller) Enroll(ctx context.Context) error {
	if e.Sealer == nil || e.Sink == nil {
		return errors.New("enroll: sealer and sink are required")
	}
	if err := e.checkURL(); err != nil {
		return err
	}
	pins, err := parsePin(e.Cfg.CAPin)
	if err != nil {
		return err
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("enroll: generate tls key: %w", err)
	}
	nkSeed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(nkSeed); err != nil {
		return fmt.Errorf("enroll: generate nkey: %w", err)
	}
	defer zero(nkSeed)
	nkPub := EncodeNKeyPublic(ed25519.NewKeyFromSeed(nkSeed).Public().(ed25519.PublicKey))
	csrPEM, err := buildCSR(tlsKey, e.Cfg.Hostname)
	if err != nil {
		return err
	}
	body, err := json.Marshal(contracts.EnrollRequest{
		Token: string(e.Cfg.Token), Csr: csrPEM, NkeyPub: nkPub, Hostname: strPtr(e.Cfg.Hostname),
	})
	if err != nil {
		return err
	}
	defer zero(body)

	resp, err := e.post(ctx, body, pins)
	if err != nil {
		return err
	}
	// The server answered 200: the token is spent whatever happens next.
	e.spendToken()
	rec, err := e.verify(resp, tlsKey)
	if err != nil {
		return err
	}
	if err := e.seal(&rec, tlsKey, nkSeed, resp.BreakglassSecret); err != nil {
		return err
	}
	zero(resp.BreakglassSecret)
	if err := e.Sink.Save(ctx, rec); err != nil {
		return fmt.Errorf("enroll: persist: %w", err)
	}
	e.log().Info("enrolled", "agent_id", rec.AgentID, "tenant_id", rec.TenantID)
	return nil
}

func (e *Enroller) checkURL() error {
	u, err := url.Parse(e.Cfg.ServerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("enroll: bad server url")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && e.Cfg.AllowInsecureHTTP) {
		return nil
	}
	return ErrInsecureURL
}

// post sends the request with bounded retries. It returns the decoded 200
// body, or an error. Definitive 4xx spends the token; everything retryable
// leaves it.
func (e *Enroller) post(ctx context.Context, body []byte, pins [][]byte) (*contracts.EnrollResponse, error) {
	attempts, wait, maxWait := e.Cfg.MaxAttempts, e.Cfg.BaseBackoff, e.Cfg.MaxBackoff
	if attempts <= 0 {
		attempts = defaultEnrollAttempts
	}
	if wait <= 0 {
		wait = defaultEnrollBackoff
	}
	if maxWait <= 0 {
		maxWait = defaultEnrollMaxWait
	}
	u, err := url.Parse(e.Cfg.ServerURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("enroll: bad server url")
	}
	client := enrollClient(u.Hostname(), pins)
	endpoint := strings.TrimRight(e.Cfg.ServerURL, "/") + "/agent/enroll"
	var last error
	for i := 1; i <= attempts; i++ {
		resp, err := e.once(ctx, client, endpoint, body)
		if err == nil {
			return resp, nil
		}
		if !errors.Is(err, errTransient) {
			return nil, err
		}
		last = err
		e.log().Warn("enroll attempt failed", "attempt", i, "of", attempts)
		if i == attempts {
			break
		}
		if err := e.sleep(ctx, wait); err != nil {
			return nil, err
		}
		wait = min(wait*2, maxWait)
	}
	return nil, fmt.Errorf("enroll: giving up after %d attempts: %w", attempts, last)
}

func (e *Enroller) once(ctx context.Context, c *http.Client, endpoint string, body []byte) (*contracts.EnrollResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, enrollRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.Do(req)
	if err != nil {
		if terminalTransport(err) {
			return nil, fmt.Errorf("enroll: %w", errors.Unwrap(err))
		}
		return nil, fmt.Errorf("%w: network error", errTransient)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxEnrollResponse))
	if err != nil {
		return nil, fmt.Errorf("%w: read error", errTransient)
	}
	defer zero(raw)
	e.log().Debug("enroll response", "status", res.StatusCode)
	switch {
	case res.StatusCode == http.StatusOK:
		var w contracts.EnrollResponse
		if err := json.Unmarshal(raw, &w); err != nil {
			e.spendToken()
			return nil, ErrBadResponse
		}
		return &w, nil
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
		return nil, fmt.Errorf("%w: status %d", errTransient, res.StatusCode)
	case res.StatusCode >= 400:
		e.spendToken()
		return nil, fmt.Errorf("%w: status %d", ErrServerRejected, res.StatusCode)
	default:
		return nil, fmt.Errorf("enroll: unexpected status %d", res.StatusCode)
	}
}

// verify checks every claim of the response before anything is stored.
func (e *Enroller) verify(w *contracts.EnrollResponse, key *ecdsa.PrivateKey) (EnrollRecord, error) {
	if w.AgentId == "" || w.TenantId == "" || w.TenantKid == "" || len(w.Policy.Payload) == 0 ||
		len(w.TenantPubkey) != ed25519.PublicKeySize || len(w.BreakglassSecret) == 0 || w.AgentsUrl == "" {
		return EnrollRecord{}, ErrBadResponse
	}
	now := e.now()
	if err := verifyCert(w.Cert, w.CaChain, &key.PublicKey, now); err != nil {
		return EnrollRecord{}, err
	}
	trust := domain.Trust{TenantID: w.TenantId, AgentID: w.AgentId,
		Keys: map[string]ed25519.PublicKey{w.TenantKid: ed25519.PublicKey(w.TenantPubkey)}}
	policy, err := json.Marshal(w.Policy)
	if err != nil {
		return EnrollRecord{}, ErrBadResponse
	}
	res := domain.ApplyPolicy(policy, trust, now, domain.DefaultPolicyDoc(), 0)
	if !res.Accepted {
		return EnrollRecord{}, fmt.Errorf("enroll: policy rejected: %w", res.Err)
	}
	rec := EnrollRecord{AgentID: w.AgentId, TenantID: w.TenantId, TenantKid: w.TenantKid,
		TenantPubkey: w.TenantPubkey, CertPEM: w.Cert, CAChainPEM: w.CaChain, AgentsURL: w.AgentsUrl,
		PolicyEnvelope: policy}
	if w.NatsJwt != nil {
		rec.NatsJWT = *w.NatsJwt
	}
	if w.ServerIps != nil {
		rec.ServerIPs = *w.ServerIps
	}
	return rec, nil
}

func verifyCert(certPEM, chainPEM string, want *ecdsa.PublicKey, now time.Time) error {
	blk, _ := pem.Decode([]byte(certPEM))
	if blk == nil {
		return fmt.Errorf("%w: certificate", ErrBadResponse)
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return fmt.Errorf("%w: certificate", ErrBadResponse)
	}
	if !want.Equal(cert.PublicKey) {
		return errors.New("enroll: issued certificate does not carry the host key")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(chainPEM)) {
		return fmt.Errorf("%w: ca chain", ErrBadResponse)
	}
	_, err = cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return fmt.Errorf("enroll: certificate does not chain to the returned CA: %w", err)
	}
	return nil
}

// seal protects the private material. Plain copies are zeroed right after.
func (e *Enroller) seal(rec *EnrollRecord, key *ecdsa.PrivateKey, seed, breakGlass []byte) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	defer zero(der)
	if rec.SealedTLSKey, err = e.Sealer.Seal(der, e.Cfg.InstallID); err != nil {
		return fmt.Errorf("enroll: seal tls key: %w", err)
	}
	nk := []byte(EncodeNKeySeed(seed))
	defer zero(nk)
	if rec.SealedNKeySeed, err = e.Sealer.Seal(nk, e.Cfg.InstallID); err != nil {
		return fmt.Errorf("enroll: seal nkey seed: %w", err)
	}
	if rec.SealedBreakGlass, err = e.Sealer.Seal(breakGlass, e.Cfg.InstallID); err != nil {
		return fmt.Errorf("enroll: seal break-glass secret: %w", err)
	}
	rec.NKeyPub = EncodeNKeyPublic(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	return nil
}

func (e *Enroller) spendToken() {
	zero(e.Cfg.Token)
	if e.ClearToken != nil {
		if err := e.ClearToken(); err != nil {
			e.log().Error("enroll: clearing the stored token failed")
		}
	}
}

// enrollClient builds the TLS client. Without pins the system roots and the
// hostname are verified. With pins, verifyPinned runs instead of the default
// verification. Redirects are never followed: the token must reach only the
// configured server.
func enrollClient(host string, pins [][]byte) *http.Client {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(pins) > 0 {
		cfg.InsecureSkipVerify = true //nolint:gosec // VerifyConnection replaces the default verification
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			// The expected host comes from SERVER_URL: cs.ServerName is empty for IP
			// addresses (SNI never carries IPs), which would skip the host check.
			return verifyPinned(cs.PeerCertificates, host, pins, time.Now())
		}
	}
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// verifyPinned verifies the presented chain for host with the certificates
// whose SPKI is pinned as the only trust anchors (so a private CA needs no
// system roots). Forging a chain needs the private key of a pinned
// certificate, and the host name is checked like in any TLS client. A leaf
// renewed under a pinned CA keeps working.
func verifyPinned(chain []*x509.Certificate, host string, pins [][]byte, now time.Time) error {
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	anchors := 0
	for i, c := range chain {
		if isPinned(c, pins) {
			roots.AddCert(c)
			anchors++
		} else if i > 0 {
			inter.AddCert(c)
		}
	}
	if len(chain) == 0 || anchors == 0 {
		return ErrPinMismatch
	}
	if host == "" {
		// x509 skips the host check when DNSName is empty: fail closed.
		return fmt.Errorf("%w: empty server name", ErrServerIdentity)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: host,
		CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrServerIdentity, err)
	}
	return nil
}

func isPinned(c *x509.Certificate, pins [][]byte) bool {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	for _, p := range pins {
		if subtle.ConstantTimeCompare(sum[:], p) == 1 {
			return true
		}
	}
	return false
}

// terminalTransport reports TLS identity failures: retrying cannot help and
// the server never saw the token.
func terminalTransport(err error) bool {
	var cv *tls.CertificateVerificationError
	return errors.Is(err, ErrPinMismatch) || errors.Is(err, ErrServerIdentity) || errors.As(err, &cv)
}

// parsePin parses the comma separated SERVER_CA_PIN list. Empty means no pin;
// any malformed entry fails closed.
func parsePin(list string) ([][]byte, error) {
	var out [][]byte
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "sha256/"))
		if s == "" {
			continue
		}
		if b, err := hex.DecodeString(s); err == nil && len(b) == sha256.Size {
			out = append(out, b)
		} else if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == sha256.Size {
			out = append(out, b)
		} else {
			return nil, ErrBadPin
		}
	}
	return out, nil
}

func buildCSR(key *ecdsa.PrivateKey, host string) (string, error) {
	cn := host
	if cn == "" {
		cn = defaultAgentCN
	}
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, key)
	if err != nil {
		return "", fmt.Errorf("enroll: build csr: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func (e *Enroller) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Enroller) sleep(ctx context.Context, d time.Duration) error {
	if e.Sleep != nil {
		return e.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (e *Enroller) log() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func zero(b []byte) { clear(b) }

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
