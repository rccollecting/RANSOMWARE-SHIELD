package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/fake"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/store"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// ------------------------------------------------------------------ CA

type testCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    string
	serial atomic.Int64
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Shield Agents CA (test)"},
		NotBefore: t0.Add(-24 * time.Hour), NotAfter: t0.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	ca := &testCA{cert: c, key: k, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	ca.serial.Store(100)
	return ca
}

// issue firma el CSR con el SAN URI del agente.
func (ca *testCA) issue(t *testing.T, csrPEM, tenant, agent string, nb, na time.Time) string {
	t.Helper()
	b, _ := pem.Decode([]byte(csrPEM))
	if b == nil {
		t.Fatal("CSR ilegible")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("CSR inválido: %v", err)
	}
	u, _ := url.Parse(AgentURI(tenant, agent))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(ca.serial.Add(1)), Subject: pkix.Name{CommonName: agent},
		NotBefore: nb, NotAfter: na, URIs: []*url.URL{u},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// --------------------------------------------------------------- tenant

type tenantSigner struct {
	kid  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newTenant(t *testing.T) tenantSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return tenantSigner{kid: "tenant-t1-2026-12", priv: priv, pub: pub}
}

func (ts tenantSigner) keys() []shieldv1.TenantKey {
	return []shieldv1.TenantKey{{KID: ts.kid, PublicKey: base64.StdEncoding.EncodeToString(ts.pub)}}
}

func (ts tenantSigner) signRaw(t *testing.T, pl shieldv1.EnvelopePayload) shieldv1.SignedEnvelope {
	t.Helper()
	raw, err := json.Marshal(pl)
	if err != nil {
		t.Fatal(err)
	}
	return shieldv1.SignedEnvelope{Payload: base64.StdEncoding.EncodeToString(raw),
		Sigs: []shieldv1.Signature{{KID: ts.kid, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(ts.priv, raw))}}}
}

func (ts tenantSigner) policy(t *testing.T, p shieldv1.Policy, seq int64, issued time.Time) shieldv1.SignedEnvelope {
	t.Helper()
	body, _ := json.Marshal(p)
	return ts.signRaw(t, shieldv1.EnvelopePayload{Kind: shieldv1.KindPolicy, TenantID: "t1", Target: "*", Seq: seq,
		IssuedAt: issued, ExpiresAt: issued.Add(365 * 24 * time.Hour), Body: body})
}

func (ts tenantSigner) command(t *testing.T, kind shieldv1.EnvelopeKind, typ string, seq int64, issued time.Time) shieldv1.SignedEnvelope {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"type": typ})
	return ts.signRaw(t, shieldv1.EnvelopePayload{Kind: kind, TenantID: "t1", Target: "a1", Seq: seq,
		IssuedAt: issued, ExpiresAt: issued.Add(10 * time.Minute), Body: body})
}

func policyV(v int64) shieldv1.Policy {
	p := shieldv1.DefaultPolicy()
	p.Version = v
	return p
}

// -------------------------------------------------------------- enroller

type fakeEnroller struct {
	fn   func(req shieldv1.EnrollRequest) (shieldv1.EnrollResponse, error)
	reqs []shieldv1.EnrollRequest
}

func (f *fakeEnroller) Enroll(_ context.Context, req shieldv1.EnrollRequest) (shieldv1.EnrollResponse, error) {
	f.reqs = append(f.reqs, req)
	return f.fn(req)
}

func breakglass() string { return base64.StdEncoding.EncodeToString(make([]byte, 32)) }

// --------------------------------------------------------------- harness

type harness struct {
	t      *testing.T
	dir    string
	db     *store.DB
	clock  *fake.Clock
	ca     *testCA
	tenant tenantSigner
	cp     *fake.ControlPlane
	id     ports.Identity
}

// enrollResponse arma una respuesta de enrolamiento válida para el CSR.
func (h *harness) enrollResponse(req shieldv1.EnrollRequest, pol shieldv1.SignedEnvelope) shieldv1.EnrollResponse {
	now := h.clock.Now()
	return shieldv1.EnrollResponse{
		AgentID: "a1", TenantID: "t1",
		CertPEM:          h.ca.issue(h.t, req.CSRPEM, "t1", "a1", now.Add(-time.Hour), now.Add(90*24*time.Hour)),
		CAChainPEM:       h.ca.pem,
		AgentsURL:        "https://agents.shield.test/v1",
		TenantKeys:       h.tenant.keys(),
		Policy:           pol,
		BreakglassSecret: breakglass(),
		HeartbeatSeconds: 15,
		ServerIPs:        []string{"203.0.113.10"},
	}
}

// newHarness abre una base temporal y deja el agente enrolado con la
// política v1 (seq 1) firmada por el tenant.
func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "agent.db"), store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h := &harness{t: t, dir: dir, db: db, clock: fake.NewClock(t0), ca: newTestCA(t), tenant: newTenant(t), cp: fake.NewControlPlane()}
	pol := h.tenant.policy(t, policyV(1), 1, t0.Add(-time.Minute))
	enr := &fakeEnroller{fn: func(req shieldv1.EnrollRequest) (shieldv1.EnrollResponse, error) {
		return h.enrollResponse(req, pol), nil
	}}
	id, err := Enroll(context.Background(), EnrollParams{ServerURL: "https://app.shield.test", Token: "tok-SECRETO-123", AgentVersion: "test"},
		EnrollDeps{Store: db, Protector: fake.Protector{}, Enroller: enr, Host: ports.HostInfo{Hostname: "SRV01", OSVersion: "Windows Server 2022"},
			Clock: h.clock, Logger: quietLog()})
	if err != nil {
		t.Fatal(err)
	}
	h.id = id
	return h
}

// agent arma un agente sobre la base del harness. mod permite cambiar deps.
func (h *harness) agent(cfg Config, mod func(*Deps)) *Agent {
	if cfg.Version == "" {
		cfg.Version = "test"
	}
	d := Deps{
		Store: h.db, Protector: fake.Protector{},
		NewControlPlane: func(ports.Identity) (ports.ControlPlane, error) { return h.cp, nil },
		Host:            ports.HostInfo{Hostname: "SRV01", OSVersion: "Windows Server 2022"},
		Clock:           h.clock, Logger: quietLog(),
	}
	if mod != nil {
		mod(&d)
	}
	return New(cfg, d)
}

// prepared arma el agente y lo deja listo sin goroutines (tests directos).
func (h *harness) prepared(cfg Config, mod func(*Deps)) *Agent {
	h.t.Helper()
	a := h.agent(cfg, mod)
	if err := a.prepare(); err != nil {
		h.t.Fatal(err)
	}
	return a
}

// auditKinds devuelve los kinds de la auditoría local, en orden.
func (h *harness) auditKinds() []shieldv1.AuditKind {
	h.t.Helper()
	recs, err := h.db.AuditRecords()
	if err != nil {
		h.t.Fatal(err)
	}
	var out []shieldv1.AuditKind
	for _, r := range recs {
		out = append(out, r.Entry.Kind)
	}
	return out
}

func countKind(ks []shieldv1.AuditKind, k shieldv1.AuditKind) int {
	n := 0
	for _, x := range ks {
		if x == k {
			n++
		}
	}
	return n
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no ocurrió a tiempo: %s", what)
}
