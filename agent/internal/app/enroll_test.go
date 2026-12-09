package app_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/fake"
	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

const (
	enTenant  = "t1"
	enKid     = "tenant-k1"
	enToken   = "ENROLL-TOKEN-SECRET-abc123"
	enBGSec   = "break-glass-secret-0123456789abcdef"
	enAgentID = "agent-77"
)

var enT0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// enrollServer is a fake control plane: a real TLS endpoint that signs the CSR
// it receives with a throwaway CA and answers like /agent/enroll.
type enrollServer struct {
	ts         *httptest.Server
	caKey      *ecdsa.PrivateKey
	caPEM      string
	tlsCAKey   *ecdsa.PrivateKey
	tlsCA      string
	leaf       atomic.Pointer[tls.Certificate]
	tb         *testing.T
	tenantPub  ed25519.PublicKey
	tenantPriv ed25519.PrivateKey
	hits       atomic.Int32
	// override lets a test answer a given attempt (1-based) with a status.
	override func(n int) int
	badSig   bool
	mu       sync.Mutex
	lastReq  map[string]any
	rawReq   []byte
}

func newEnrollServer(t *testing.T) *enrollServer {
	t.Helper()
	s := &enrollServer{tb: t}
	var err error
	s.tenantPub, s.tenantPriv, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.caKey, s.caPEM = newCA(t, "enroll ca")
	s.tlsCAKey, s.tlsCA = newCA(t, "transport ca")
	s.rotateLeaf(t)
	s.ts = httptest.NewUnstartedServer(http.HandlerFunc(s.handle))
	// GetConfigForClient always runs, so a rotated leaf is served even to
	// clients that send no SNI (an IP URL).
	s.ts.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*s.leaf.Load()}}, nil
	}}
	s.ts.StartTLS()
	t.Cleanup(s.ts.Close)
	return s
}

// newCA returns a throwaway CA key and its PEM.
func newCA(t *testing.T, cn string) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: enT0.Add(-24 * time.Hour), NotAfter: time.Now().Add(240 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// rotateLeaf issues a new server key under the transport CA, like a renewal.
func (s *enrollServer) rotateLeaf(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caCert := mustCert(t, s.tlsCA)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, s.tlsCAKey)
	if err != nil {
		t.Fatal(err)
	}
	s.leaf.Store(&tls.Certificate{Certificate: [][]byte{der, caCert.Raw}, PrivateKey: key})
}

func mustCert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode([]byte(p))
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func spkiPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (s *enrollServer) caPin() string { return spkiPin(mustCert(s.t(), s.tlsCA)) }

func (s *enrollServer) leafPin() string {
	c, _ := x509.ParseCertificate(s.leaf.Load().Certificate[0])
	return spkiPin(c)
}

func (s *enrollServer) t() *testing.T { return s.tb }

func (s *enrollServer) policy(t *testing.T) json.RawMessage {
	d := domain.DefaultPolicyDoc()
	d.Version = 1
	body, _ := json.Marshal(d)
	payload, _ := json.Marshal(domain.EnvelopePayload{Kind: domain.KindPolicy, TenantID: enTenant,
		Target: "*", Seq: 1, IssuedAt: enT0, ExpiresAt: enT0.Add(time.Hour), Body: body})
	key := s.tenantPriv
	if s.badSig {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	}
	raw, _ := json.Marshal(domain.Envelope{Payload: payload,
		Sigs: []domain.Signature{{Kid: enKid, Sig: ed25519.Sign(key, payload)}}})
	return raw
}

func (s *enrollServer) handle(w http.ResponseWriter, r *http.Request) {
	n := int(s.hits.Add(1))
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.rawReq = body
	_ = json.Unmarshal(body, &s.lastReq)
	s.mu.Unlock()
	if s.override != nil {
		if code := s.override(n); code != 0 {
			http.Error(w, `{"code":"x","message":"y"}`, code)
			return
		}
	}
	var req map[string]string
	_ = json.Unmarshal(body, &req)
	if req["token"] != enToken {
		http.Error(w, `{"code":"token","message":"bad token"}`, http.StatusUnauthorized)
		return
	}
	blk, _ := pem.Decode([]byte(req["csr"]))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		http.Error(w, `{"code":"csr","message":"bad csr"}`, http.StatusBadRequest)
		return
	}
	caBlk, _ := pem.Decode([]byte(s.caPEM))
	ca, _ := x509.ParseCertificate(caBlk.Bytes)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: enAgentID},
		NotBefore: enT0.Add(-time.Minute), NotAfter: enT0.Add(30 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, csr.PublicKey, s.caKey)
	if err != nil {
		http.Error(w, "x", 500)
		return
	}
	resp := map[string]any{
		"agent_id":          enAgentID,
		"cert":              string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"ca_chain":          s.caPEM,
		"agents_url":        "wss://agents.example.test",
		"server_ips":        []string{"203.0.113.10"},
		"nats_jwt":          "jwt-value",
		"tenant_pubkey":     s.tenantPub,
		"tenant_id":         enTenant,
		"tenant_kid":        enKid,
		"policy":            s.policy(nil),
		"breakglass_secret": []byte(enBGSec),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

type enrollSink struct {
	mu   sync.Mutex
	recs []app.EnrollRecord
}

func (m *enrollSink) Save(_ context.Context, r app.EnrollRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = append(m.recs, r)
	return nil
}

type enrollRig struct {
	e       *app.Enroller
	sink    *enrollSink
	logs    *bytes.Buffer
	cleared *atomic.Int32
	token   []byte
	sleeps  *[]time.Duration
}

func newEnrollRig(t *testing.T, url, pin string) *enrollRig {
	t.Helper()
	r := &enrollRig{sink: &enrollSink{}, logs: &bytes.Buffer{}, cleared: &atomic.Int32{}, token: []byte(enToken)}
	var sleeps []time.Duration
	r.sleeps = &sleeps
	log := slog.New(slog.NewTextHandler(r.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r.e = &app.Enroller{
		Cfg: app.EnrollConfig{ServerURL: url, CAPin: pin, Token: r.token, Hostname: "host-1",
			InstallID: []byte("install-id-1"), MaxAttempts: 4, BaseBackoff: time.Second, MaxBackoff: 3 * time.Second},
		Sealer: fake.Sealer{}, Sink: r.sink, Log: log,
		ClearToken: func() error { r.cleared.Add(1); return nil },
		Now:        func() time.Time { return enT0.Add(time.Minute) },
		Sleep:      func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil },
	}
	return r
}

func tokenWiped(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func TestEnrollHappyPath(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	if err := r.e.Enroll(context.Background()); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if len(r.sink.recs) != 1 {
		t.Fatalf("records saved = %d, want 1", len(r.sink.recs))
	}
	rec := r.sink.recs[0]
	if rec.AgentID != enAgentID || rec.TenantID != enTenant || rec.AgentsURL != "wss://agents.example.test" || rec.NatsJWT != "jwt-value" {
		t.Errorf("record fields wrong: %+v", rec)
	}
	if len(rec.PolicyEnvelope) == 0 {
		t.Error("verified policy envelope not kept")
	}
	// The sealed TLS key is a P-256 key whose public half is in the issued cert.
	ent := []byte("install-id-1")
	der, err := fake.Sealer{}.Open(rec.SealedTLSKey, ent)
	if err != nil {
		t.Fatalf("open tls key: %v", err)
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil || key.Curve != elliptic.P256() {
		t.Fatalf("sealed tls key is not a P-256 key: %v", err)
	}
	blk, _ := pem.Decode([]byte(rec.CertPEM))
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !key.PublicKey.Equal(cert.PublicKey) {
		t.Fatalf("cert does not carry the host key: %v", err)
	}
	// The nkey seed is sealed and matches the public part sent.
	seed, err := fake.Sealer{}.Open(rec.SealedNKeySeed, ent)
	if err != nil || !strings.HasPrefix(string(seed), "SU") {
		t.Fatalf("sealed nkey seed: %q %v", seed, err)
	}
	if got := nkeyPubFromSeed(t, string(seed)); got != rec.NKeyPub {
		t.Errorf("nkey pub %q != derived %q", rec.NKeyPub, got)
	}
	if !strings.HasPrefix(rec.NKeyPub, "U") || len(rec.NKeyPub) != 56 {
		t.Errorf("nkey pub shape: %q", rec.NKeyPub)
	}
	bg, err := fake.Sealer{}.Open(rec.SealedBreakGlass, ent)
	if err != nil || string(bg) != enBGSec {
		t.Errorf("break-glass secret not sealed intact: %q %v", bg, err)
	}
	if _, err := (fake.Sealer{}).Open(rec.SealedTLSKey, []byte("other")); err == nil {
		t.Error("blob opened with the wrong entropy")
	}
	// What went on the wire: CSR and public parts only.
	if !strings.Contains(string(s.rawReq), "BEGIN CERTIFICATE REQUEST") || strings.Contains(string(s.rawReq), "PRIVATE") {
		t.Errorf("request must carry a CSR and no private material: %s", s.rawReq)
	}
	if strings.Contains(string(s.rawReq), string(seed)) {
		t.Error("nkey seed leaked into the request")
	}
	if s.lastReq["nkey_pub"] != rec.NKeyPub || s.lastReq["hostname"] != "host-1" {
		t.Errorf("request fields: %v", s.lastReq)
	}
	// The token is spent: wiped from memory and from config.
	if !tokenWiped(r.token) || r.cleared.Load() != 1 {
		t.Errorf("token not wiped (mem=%v cleared=%d)", tokenWiped(r.token), r.cleared.Load())
	}
}

func TestEnrollNoSecretsInLogs(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	if err := r.e.Enroll(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec := r.sink.recs[0]
	seed, _ := fake.Sealer{}.Open(rec.SealedNKeySeed, []byte("install-id-1"))
	der, _ := fake.Sealer{}.Open(rec.SealedTLSKey, []byte("install-id-1"))
	for name, secret := range map[string]string{
		"token": enToken, "break-glass": enBGSec, "break-glass b64": base64.StdEncoding.EncodeToString([]byte(enBGSec)),
		"nkey seed": string(seed), "tls key b64": base64.StdEncoding.EncodeToString(der),
	} {
		if strings.Contains(r.logs.String(), secret) {
			t.Errorf("log leaks %s", name)
		}
	}
	if r.logs.Len() == 0 {
		t.Error("expected some log output, the assertion above would be vacuous")
	}
}

func TestEnrollPinMismatchFailsClosed(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	wrong := sha256.Sum256([]byte("not the key"))
	r := newEnrollRig(t, s.ts.URL, base64.StdEncoding.EncodeToString(wrong[:]))
	err := r.e.Enroll(context.Background())
	if !errors.Is(err, app.ErrPinMismatch) {
		t.Fatalf("err = %v, want ErrPinMismatch", err)
	}
	if s.hits.Load() != 0 {
		t.Error("request reached the server despite the pin mismatch")
	}
	if len(r.sink.recs) != 0 || tokenWiped(r.token) || r.cleared.Load() != 0 {
		t.Error("pin failure must persist nothing and keep the unspent token")
	}
	if len(*r.sleeps) != 0 {
		t.Error("pin mismatch must not be retried")
	}
}

func TestEnrollWithoutPinRejectsUnknownCA(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	r := newEnrollRig(t, s.ts.URL, "")
	if err := r.e.Enroll(context.Background()); err == nil {
		t.Fatal("self-signed server accepted with system roots")
	}
	if s.hits.Load() != 0 || len(r.sink.recs) != 0 || tokenWiped(r.token) {
		t.Error("untrusted server must see no request and leave state untouched")
	}
}

func TestEnrollRejectsBadPolicySignature(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	s.badSig = true
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	err := r.e.Enroll(context.Background())
	if !errors.Is(err, domain.ErrBadSignature) {
		t.Fatalf("err = %v, want ErrBadSignature", err)
	}
	if len(r.sink.recs) != 0 {
		t.Error("nothing may be persisted when the policy does not verify")
	}
	if !tokenWiped(r.token) {
		t.Error("the server consumed the token, it must be wiped")
	}
}

func TestEnrollReusedTokenIsDefinitive(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	copy(r.token, "USED-TOKEN-XXXXXXXXXXXXXXXXX"[:len(r.token)])
	err := r.e.Enroll(context.Background())
	if !errors.Is(err, app.ErrServerRejected) {
		t.Fatalf("err = %v, want ErrServerRejected", err)
	}
	if s.hits.Load() != 1 || len(*r.sleeps) != 0 {
		t.Errorf("4xx must not be retried (hits=%d)", s.hits.Load())
	}
	if !tokenWiped(r.token) || r.cleared.Load() != 1 || len(r.sink.recs) != 0 {
		t.Error("rejected token must be wiped and nothing saved")
	}
}

func TestEnrollRetries5xxWithBoundedBackoff(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	s.override = func(n int) int {
		switch n {
		case 1:
			return http.StatusBadGateway
		case 2:
			return http.StatusTooManyRequests
		case 3:
			return http.StatusServiceUnavailable
		}
		return 0
	}
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	if err := r.e.Enroll(context.Background()); err != nil {
		t.Fatalf("enroll after transient errors: %v", err)
	}
	if s.hits.Load() != 4 {
		t.Errorf("hits = %d, want 4", s.hits.Load())
	}
	want := []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}
	got := *r.sleeps
	if len(got) != len(want) {
		t.Fatalf("sleeps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("sleep %d = %v, want %v (doubling, capped at MaxBackoff)", i, got[i], want[i])
		}
	}
	if !tokenWiped(r.token) || len(r.sink.recs) != 1 {
		t.Error("success after retries must save once and wipe the token")
	}
}

func TestEnrollGivesUpAfterMaxAttemptsKeepingToken(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	s.override = func(int) int { return http.StatusInternalServerError }
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	err := r.e.Enroll(context.Background())
	if err == nil || errors.Is(err, app.ErrServerRejected) {
		t.Fatalf("err = %v, want a transient failure", err)
	}
	if s.hits.Load() != 4 {
		t.Errorf("hits = %d, want MaxAttempts=4", s.hits.Load())
	}
	if tokenWiped(r.token) || r.cleared.Load() != 0 || len(r.sink.recs) != 0 {
		t.Error("5xx exhaustion must keep the token for a later retry and save nothing")
	}
}

func TestEnrollRefusesPlainHTTP(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(plain.Close)
	r := newEnrollRig(t, plain.URL, "")
	if err := r.e.Enroll(context.Background()); !errors.Is(err, app.ErrInsecureURL) {
		t.Fatalf("err = %v, want ErrInsecureURL", err)
	}
	if hits.Load() != 0 || tokenWiped(r.token) {
		t.Error("plain http must be refused before anything is sent")
	}
}

func TestEnrollPlainHTTPOnlyWithTestFlag(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "{}", http.StatusUnauthorized)
	}))
	t.Cleanup(plain.Close)
	r := newEnrollRig(t, plain.URL, "")
	r.e.Cfg.AllowInsecureHTTP = true
	if err := r.e.Enroll(context.Background()); !errors.Is(err, app.ErrServerRejected) {
		t.Fatalf("err = %v, want the server answer (flag lets the request through)", err)
	}
	if hits.Load() != 1 {
		t.Errorf("hits = %d, want 1", hits.Load())
	}
}

func TestEnrollDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Add(1) }))
	t.Cleanup(target.Close)
	s := newEnrollServer(t)
	s.ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	})
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	if err := r.e.Enroll(context.Background()); err == nil {
		t.Fatal("redirect treated as success")
	}
	if leaked.Load() != 0 {
		t.Error("the token followed a redirect to another host")
	}
}

// nkeyPubFromSeed decodes a NATS user seed (base32, 2 prefix bytes, 32 byte
// seed, crc16) and re-encodes the derived public key the same way.
func nkeyPubFromSeed(t *testing.T, seed string) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	if err != nil || len(raw) != 36 {
		t.Fatalf("seed decode: %v len=%d", err, len(raw))
	}
	pub := ed25519.NewKeyFromSeed(raw[2:34]).Public().(ed25519.PublicKey)
	return app.EncodeNKeyPublic(pub)
}

func randPin() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func TestEnrollPinnedCASurvivesLeafRotation(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	oldLeaf := s.leafPin()
	s.rotateLeaf(t) // renewal with a new key under the same CA
	r := newEnrollRig(t, s.ts.URL, s.caPin())
	if err := r.e.Enroll(context.Background()); err != nil {
		t.Fatalf("CA pin must survive a leaf renewal: %v", err)
	}
	// Contrast: a pin on the old leaf key anchors nothing after the renewal.
	r2 := newEnrollRig(t, s.ts.URL, oldLeaf)
	if err := r2.e.Enroll(context.Background()); !errors.Is(err, app.ErrPinMismatch) {
		t.Fatalf("stale leaf pin err = %v, want ErrPinMismatch", err)
	}
}

func TestEnrollPinnedLeafAndBackupPins(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	for name, pin := range map[string]string{
		"leaf":          s.leafPin(),
		"backup second": randPin() + ", " + s.caPin(),
		"backup first":  s.caPin() + "," + randPin(),
		"sha256 prefix": "sha256/" + s.caPin(),
	} {
		r := newEnrollRig(t, s.ts.URL, pin)
		if err := r.e.Enroll(context.Background()); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEnrollOtherCAFails(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	_, other := newCA(t, "attacker ca")
	r := newEnrollRig(t, s.ts.URL, spkiPin(mustCert(t, other)))
	if err := r.e.Enroll(context.Background()); !errors.Is(err, app.ErrPinMismatch) {
		t.Fatalf("err = %v, want ErrPinMismatch", err)
	}
	if s.hits.Load() != 0 || tokenWiped(r.token) {
		t.Error("untrusted server must see nothing and the token must stay")
	}
}

func TestEnrollHostnameMismatchFailsEvenWithPinMatch(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(s.ts.URL, "https://"))
	r := newEnrollRig(t, "https://localhost:"+port, s.caPin())
	if err := r.e.Enroll(context.Background()); !errors.Is(err, app.ErrServerIdentity) {
		t.Fatalf("err = %v, want ErrServerIdentity (cert is for 127.0.0.1 only)", err)
	}
	if s.hits.Load() != 0 || tokenWiped(r.token) || len(*r.sleeps) != 0 {
		t.Error("identity failure must send nothing, keep the token and not retry")
	}
}

func TestEnrollRejectsMalformedPin(t *testing.T) {
	t.Parallel()
	s := newEnrollServer(t)
	r := newEnrollRig(t, s.ts.URL, s.caPin()+",not-a-pin")
	if err := r.e.Enroll(context.Background()); !errors.Is(err, app.ErrBadPin) {
		t.Fatalf("err = %v, want ErrBadPin", err)
	}
	if s.hits.Load() != 0 {
		t.Error("a malformed pin must fail closed before connecting")
	}
}
