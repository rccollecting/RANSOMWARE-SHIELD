package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"ransomware-shield/server/internal/adapters/natsx"
	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/domain"
)

const (
	enrollTenant = "5b0f3c1e-2d4a-4f6b-8c7d-9e0a1b2c3d4e"
	enrollAgent  = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
)

type fakeEnrollStore struct {
	calls       int
	err         error
	grant       domain.EnrollGrant
	issued      domain.EnrollIssued
	lastHash    []byte
	lastHost    string
	issueResult error
}

func (f *fakeEnrollStore) Enroll(_ context.Context, h []byte, _ time.Time, host, _ string, issue func(domain.EnrollGrant) (domain.EnrollIssued, error)) error {
	f.calls++
	f.lastHash, f.lastHost = h, host
	if f.err != nil {
		return f.err
	}
	var err error
	f.issued, err = issue(f.grant)
	f.issueResult = err
	return err
}

type enrollEnv struct {
	h      *Enrollment
	store  *fakeEnrollStore
	srv    http.Handler
	now    time.Time
	signer *pki.TenantKey
	root   *x509.Certificate
	issue  *pki.CA
}

func newEnrollEnv(t *testing.T) *enrollEnv {
	t.Helper()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	root, err := pki.NewRootCA(now)
	if err != nil {
		t.Fatal(err)
	}
	issuing, err := pki.NewIssuingCA(root, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := pki.GenerateTenantKey()
	if err != nil {
		t.Fatal(err)
	}
	sealedKey, err := signer.Seal(testMasterKey, enrollTenant)
	if err != nil {
		t.Fatal(err)
	}
	op, err := natsx.NewOperator()
	if err != nil {
		t.Fatal(err)
	}
	acct, err := op.NewTenantAccount(enrollTenant, now)
	if err != nil {
		t.Fatal(err)
	}
	sealedSeed, err := acct.SealSeed(testMasterKey, enrollTenant)
	if err != nil {
		t.Fatal(err)
	}
	st := &fakeEnrollStore{grant: domain.EnrollGrant{
		TenantID: enrollTenant, AgentID: enrollAgent,
		Keys:   domain.TenantKeys{SigningKeyEnc: sealedKey, NATSAccountJWT: acct.JWT, NATSSeedEnc: sealedSeed},
		Policy: domain.PolicyVersion{Version: 7, Body: []byte(`{"version":7,"mode":"shadow"}`)},
	}}
	clock := func() time.Time { return now }
	en := &Enrollment{
		Now: clock,
		Enroll: &AgentEnroller{
			Store: st, CA: issuing, Root: root.Cert, MasterKey: testMasterKey, Now: clock,
			AgentsURL: "wss://agents.example.test", ServerIPs: []string{"203.0.113.10"},
			IPs: NewIPLimiter(10, time.Minute, clock), Tokens: NewIPLimiter(5, time.Minute, clock),
		},
	}
	mux := http.NewServeMux()
	en.Auth = &Auth{Now: clock}
	en.Tokens = &fakeTokenStore{}
	en.Routes(mux)
	return &enrollEnv{h: en, store: st, srv: mux, now: now, signer: signer, root: root.Cert, issue: issuing}
}

const goodToken = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG" // 43 chars

func csrFor(t *testing.T, key any, tmpl *x509.CertificateRequest) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func nkeyPub(t *testing.T) string {
	t.Helper()
	kp, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := kp.PublicKey()
	return pub
}

func (e *enrollEnv) post(body any, remote string, hdr ...string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("POST", "/api/v1/agent/enroll", bytes.NewReader(raw))
	req.RemoteAddr = remote
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func (e *enrollEnv) validBody(t *testing.T, token string) map[string]any {
	return map[string]any{"token": token, "csr": csrFor(t, p256Key(t), &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc"}}),
		"nkey_pub": nkeyPub(t), "hostname": "pc-1"}
}

type enrollOut struct {
	AgentID          string          `json:"agent_id"`
	Cert             string          `json:"cert"`
	CaChain          string          `json:"ca_chain"`
	NatsJWT          string          `json:"nats_jwt"`
	AgentsURL        string          `json:"agents_url"`
	ServerIPs        []string        `json:"server_ips"`
	TenantPubkey     []byte          `json:"tenant_pubkey"`
	TenantID         string          `json:"tenant_id"`
	TenantKid        string          `json:"tenant_kid"`
	Policy           json.RawMessage `json:"policy"`
	BreakglassSecret []byte          `json:"breakglass_secret"`
}

func TestEnrollIssuesTheServerSideIdentityAndIgnoresRequestedSANs(t *testing.T) {
	e := newEnrollEnv(t)
	key, nk := p256Key(t), nkeyPub(t)
	evil, _ := url.Parse("urn:shield:tenant:victim:agent:root")
	csr := csrFor(t, key, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "admin"}, DNSNames: []string{"agents.example.test"}, URIs: []*url.URL{evil},
		ExtraExtensions: []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{5, 0}}},
	})
	rec := e.post(map[string]any{"token": goodToken, "csr": csr, "nkey_pub": nk, "hostname": "pc-1", "tenant_id": "victim"}, "198.51.100.5:1")
	if rec.Code != 200 {
		t.Fatalf("status %d body %s", rec.Code, rec.Body)
	}
	var out enrollOut
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.TenantID != enrollTenant || out.AgentID != enrollAgent {
		t.Errorf("ids = %s / %s: the tenant must come from the token row", out.TenantID, out.AgentID)
	}
	blk, _ := pem.Decode([]byte(out.Cert))
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:shield:tenant:"+enrollTenant+":agent:"+enrollAgent ||
		len(cert.DNSNames) != 0 || len(cert.Extensions) > 6 || cert.Subject.CommonName != enrollAgent {
		t.Errorf("requested SAN/extensions leaked into the cert: uris=%v dns=%v cn=%q", cert.URIs, cert.DNSNames, cert.Subject.CommonName)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("cert does not carry the CSR public key")
	}
	id, err := pki.NewVerifier(e.root, e.issue.Cert, nil).Verify(blk.Bytes, e.now)
	if err != nil || id.TenantID != enrollTenant || id.AgentID != enrollAgent {
		t.Errorf("cert identity = %+v (%v)", id, err)
	}
	if e.store.issued.CertSerial != hex.EncodeToString(cert.SerialNumber.Bytes()) {
		t.Errorf("recorded serial %q does not match the cert", e.store.issued.CertSerial)
	}
	if n := strings.Count(out.CaChain, "BEGIN CERTIFICATE"); n != 2 {
		t.Errorf("ca_chain has %d certs, want issuing + root", n)
	}
	if out.AgentsURL != "wss://agents.example.test" || len(out.ServerIPs) != 1 || out.ServerIPs[0] != "203.0.113.10" {
		t.Errorf("agents_url/server_ips = %q %v", out.AgentsURL, out.ServerIPs)
	}
	e.checkPolicy(t, out)
	uc, err := jwt.DecodeUserClaims(out.NatsJWT)
	if err != nil || uc.Subject != nk || !strings.Contains(strings.Join(uc.Pub.Allow, ","), "evt."+enrollAgent+".>") {
		t.Errorf("nats jwt: %+v (%v)", uc, err)
	}
	h := sha256.Sum256(out.BreakglassSecret)
	if len(out.BreakglassSecret) != 32 || !bytes.Equal(e.store.issued.BreakglassHash, h[:]) || e.store.issued.NATSUserPub != nk {
		t.Error("break-glass secret must be 32 random bytes and the server must keep only its sha256")
	}
	if !bytes.Equal(e.store.lastHash, hashToken(goodToken)) {
		t.Error("the store must look the token up by sha256")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("enrollment response must not be cached")
	}
}

func (e *enrollEnv) checkPolicy(t *testing.T, out enrollOut) {
	t.Helper()
	if !bytes.Equal(out.TenantPubkey, e.signer.Public()) || out.TenantKid != pki.KidOf(ed25519.PublicKey(out.TenantPubkey)) {
		t.Fatal("tenant_pubkey / tenant_kid do not match the tenant key")
	}
	var env struct {
		Payload []byte `json:"payload"`
		Sigs    []struct {
			Kid string `json:"kid"`
			Sig []byte `json:"sig"`
		} `json:"sigs"`
	}
	if err := json.Unmarshal(out.Policy, &env); err != nil || len(env.Sigs) != 1 {
		t.Fatalf("policy envelope: %s (%v)", out.Policy, err)
	}
	if env.Sigs[0].Kid != out.TenantKid || !ed25519.Verify(ed25519.PublicKey(out.TenantPubkey), env.Payload, env.Sigs[0].Sig) {
		t.Error("policy envelope is not signed by the tenant key")
	}
	var p pki.SignedPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Kind != "policy" || p.TenantID != enrollTenant || p.Target != enrollAgent || p.Seq != 7 ||
		!p.ExpiresAt.After(e.now) || string(p.Body) != `{"version":7,"mode":"shadow"}` {
		t.Errorf("policy payload = %+v", p)
	}
}

func TestEnrollRejectsBadCSRsWithoutConsumingTheToken(t *testing.T) {
	e := newEnrollEnv(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	good := csrFor(t, p256Key(t), &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}})
	blk, _ := pem.Decode([]byte(good))
	tampered := append([]byte(nil), blk.Bytes...)
	tampered[len(tampered)-3] ^= 0xff // corrupts the signature
	cases := map[string]string{
		"p384":      csrFor(t, p384, &x509.CertificateRequest{}),
		"tampered":  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered})),
		"not pem":   "garbage",
		"wrong pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})),
	}
	for name, csr := range cases {
		body := map[string]any{"token": goodToken, "csr": csr, "nkey_pub": nkeyPub(t)}
		if rec := e.post(body, "198.51.100.5:1"); rec.Code != 400 {
			t.Errorf("%s: status %d, want 400", name, rec.Code)
		}
	}
	body := map[string]any{"token": goodToken, "csr": good, "nkey_pub": "not-a-key"}
	if rec := e.post(body, "198.51.100.5:1"); rec.Code != 400 {
		t.Errorf("bad nkey: status %d, want 400", rec.Code)
	}
	if e.store.calls != 0 {
		t.Errorf("store called %d times: a bad request must not consume the token", e.store.calls)
	}
}

func TestEnrollTokenFailuresAreIndistinguishable(t *testing.T) {
	e := newEnrollEnv(t)
	e.store.err = domain.ErrNotFound // unknown, used and expired are the same case to the store
	var first *httptest.ResponseRecorder
	for _, tok := range []string{goodToken, "short", strings.Repeat("A", 500), ""} {
		rec := e.post(e.validBody(t, tok), "198.51.100.5:1")
		if rec.Code != 401 {
			t.Errorf("token %.8q: status %d, want 401", tok, rec.Code)
		}
		if first == nil {
			first = rec
		} else if rec.Body.String() != first.Body.String() || rec.Header().Get("Content-Type") != first.Header().Get("Content-Type") {
			t.Errorf("token %.8q: body %q differs from %q", tok, rec.Body, first.Body)
		}
	}
}

func TestEnrollRateLimitsPerIPAndPerToken(t *testing.T) {
	e := newEnrollEnv(t)
	e.store.err = domain.ErrNotFound
	for i := 0; i < 5; i++ {
		if rec := e.post(e.validBody(t, goodToken), "198.51.100.5:1"); rec.Code != 401 {
			t.Fatalf("attempt %d: status %d", i, rec.Code)
		}
	}
	if rec := e.post(e.validBody(t, goodToken), "198.51.100.77:1"); rec.Code != 429 {
		t.Errorf("6th attempt on one token from another IP: status %d, want 429", rec.Code)
	}
	for i := 0; i < 10; i++ { // distinct tokens, one IP
		tok := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32))
		_ = e.post(e.validBody(t, tok), "192.0.2.9:1")
	}
	if rec := e.post(e.validBody(t, goodToken[:42]+"X"), "192.0.2.9:1"); rec.Code != 429 {
		t.Errorf("11th attempt from one IP: status %d, want 429", rec.Code)
	}
	// A forged X-Forwarded-For from an untrusted peer does not buy a fresh budget.
	if rec := e.post(e.validBody(t, goodToken[:42]+"Y"), "192.0.2.9:1", "X-Forwarded-For", "10.9.9.9"); rec.Code != 429 {
		t.Errorf("forged X-Forwarded-For: status %d, want 429", rec.Code)
	}
}

func TestEnrollUnprovisionedTenantAnswers503AndStoreErrorsAnswer500(t *testing.T) {
	e := newEnrollEnv(t)
	e.store.err = domain.ErrTenantNotProvisioned
	if rec := e.post(e.validBody(t, goodToken), "198.51.100.5:1"); rec.Code != 503 {
		t.Errorf("unprovisioned: status %d, want 503", rec.Code)
	}
	e.store.err = errors.New("db down")
	if rec := e.post(e.validBody(t, goodToken), "198.51.100.6:1"); rec.Code != 500 || strings.Contains(rec.Body.String(), "db down") {
		t.Errorf("store error: status %d body %q, want a generic 500", rec.Code, rec.Body)
	}
}

func TestEnrollNeverLogsTokensCSRsJWTsOrSecrets(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	e := newEnrollEnv(t)
	body := e.validBody(t, goodToken)
	rec := e.post(body, "198.51.100.5:1")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	var out enrollOut
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	e.store.err = errors.New("db down")
	e.post(body, "198.51.100.6:1")
	e.store.err = domain.ErrNotFound
	e.post(body, "198.51.100.7:1")

	secrets := map[string]string{
		"token": goodToken, "csr": body["csr"].(string), "csr body": strings.Split(body["csr"].(string), "\n")[1],
		"nats jwt": out.NatsJWT, "break-glass": base64.StdEncoding.EncodeToString(out.BreakglassSecret),
		"break-glass raw": hex.EncodeToString(out.BreakglassSecret), "cert": strings.Split(out.Cert, "\n")[1],
	}
	for name, s := range secrets {
		if s != "" && strings.Contains(logs.String(), s) {
			t.Errorf("log output contains the %s", name)
		}
	}
	if logs.Len() == 0 {
		t.Error("expected the store failure to be logged (without secrets)")
	}
}
