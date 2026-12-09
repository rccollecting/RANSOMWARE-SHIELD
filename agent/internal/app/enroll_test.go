package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/fake"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/store"
	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/transport"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

const secretToken = "tok-SECRETO-de-un-solo-uso-7f3a"

// Enrolamiento de punta a punta contra un servidor HTTPS de test (con
// --server-ca-file), verificando que el token no queda en disco y que la
// clave queda protegida.
func TestEnrollOverHTTPS(t *testing.T) {
	ca, tenant := newTestCA(t), newTenant(t)
	clock := fake.NewClock(t0)
	var used int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/agent/enroll" {
			http.NotFound(w, r)
			return
		}
		var req shieldv1.EnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Token != secretToken || used > 0 {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(shieldv1.ErrorBody{Error: "token inválido o usado", Code: "invalid_token"})
			return
		}
		used++
		_ = json.NewEncoder(w).Encode(shieldv1.EnrollResponse{
			AgentID: "a1", TenantID: "t1",
			CertPEM:    ca.issue(t, req.CSRPEM, "t1", "a1", t0.Add(-time.Hour), t0.Add(90*24*time.Hour)),
			CAChainPEM: ca.pem, AgentsURL: "https://agents.shield.test/v1",
			TenantKeys: tenant.keys(), Policy: tenant.policy(t, policyV(3), 3, t0),
			BreakglassSecret: breakglass(), HeartbeatSeconds: 15,
		})
	}))
	defer srv.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})

	dbPath := filepath.Join(t.TempDir(), "agent.db")
	db, err := store.Open(dbPath, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ec, err := transport.NewEnrollClient(srv.URL, transport.Options{Trust: transport.TrustOptions{ServerCAPEM: caPEM}})
	if err != nil {
		t.Fatal(err)
	}
	deps := EnrollDeps{Store: db, Protector: fake.Protector{}, Enroller: ec, Clock: clock, Logger: quietLog(),
		Host: ports.HostInfo{Hostname: "SRV01", OSVersion: "Windows Server 2022", MachineID: "guid-1"}}
	id, err := Enroll(context.Background(), EnrollParams{ServerURL: srv.URL, Token: secretToken, ServerCAPEM: caPEM, AgentVersion: "1.0.0"}, deps)
	if err != nil {
		t.Fatal(err)
	}
	if id.AgentID != "a1" || id.TenantID != "t1" || id.ServerCAPEM != string(caPEM) || id.AgentsURL != "https://agents.shield.test/v1" {
		t.Fatalf("identidad: %+v", id)
	}
	// Clave protegida y correspondiente al certificado.
	if !bytes.HasPrefix(id.KeyBlob, []byte("FAKEDPAPI:")) || !bytes.HasPrefix(id.BreakglassBlob, []byte("FAKEDPAPI:")) {
		t.Fatal("la clave y el break-glass deben guardarse protegidos")
	}
	der, _ := fake.Protector{}.Unprotect(id.KeyBlob)
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	if !ParseLeaf(id.CertPEM).PublicKey.(*ecdsa.PublicKey).Equal(k.(*ecdsa.PrivateKey).Public()) {
		t.Fatal("el certificado no es de la clave guardada")
	}
	rec, ok, _ := db.LoadPolicy()
	if !ok || rec.Seq != 3 || rec.Version != 3 {
		t.Fatalf("política inicial: %+v %v", rec, ok)
	}
	// Re-enrolar con la identidad guardada falla sin tocar el servidor.
	if _, err := Enroll(context.Background(), EnrollParams{ServerURL: srv.URL, Token: secretToken}, deps); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("esperaba ErrAlreadyEnrolled: %v", err)
	}
	_ = db.Close()

	raw, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secretToken)) {
		t.Fatal("el token de enrolamiento quedó en disco")
	}
}

func TestEnrollRejectsBadResponses(t *testing.T) {
	ca, tenant := newTestCA(t), newTenant(t)
	other := newTestCA(t)
	good := func(req shieldv1.EnrollRequest) shieldv1.EnrollResponse {
		return shieldv1.EnrollResponse{AgentID: "a1", TenantID: "t1",
			CertPEM:    ca.issue(t, req.CSRPEM, "t1", "a1", t0.Add(-time.Hour), t0.Add(90*24*time.Hour)),
			CAChainPEM: ca.pem, AgentsURL: "https://agents.shield.test", TenantKeys: tenant.keys(),
			Policy: tenant.policy(t, policyV(1), 1, t0), BreakglassSecret: breakglass()}
	}
	otherKey := func() string { _, csr, _ := NewKeyAndCSR("x"); return csr }
	cases := []struct {
		name string
		mut  func(req shieldv1.EnrollRequest, r *shieldv1.EnrollResponse)
	}{
		{"certificado de otra clave", func(_ shieldv1.EnrollRequest, r *shieldv1.EnrollResponse) {
			r.CertPEM = other.issue(t, otherKey(), "t1", "a1", t0.Add(-time.Hour), t0.Add(time.Hour))
		}},
		{"SAN URI de otro agente", func(req shieldv1.EnrollRequest, r *shieldv1.EnrollResponse) {
			r.CertPEM = ca.issue(t, req.CSRPEM, "t1", "a2", t0.Add(-time.Hour), t0.Add(time.Hour))
		}},
		{"certificado vencido", func(req shieldv1.EnrollRequest, r *shieldv1.EnrollResponse) {
			r.CertPEM = ca.issue(t, req.CSRPEM, "t1", "a1", t0.Add(-48*time.Hour), t0.Add(-time.Hour))
		}},
		{"agents_url http", func(_ shieldv1.EnrollRequest, r *shieldv1.EnrollResponse) { r.AgentsURL = "http://agents.shield.test" }},
		{"sin claves del tenant", func(_ shieldv1.EnrollRequest, r *shieldv1.EnrollResponse) { r.TenantKeys = nil }},
		{"break-glass corto", func(_ shieldv1.EnrollRequest, r *shieldv1.EnrollResponse) { r.BreakglassSecret = "AAAA" }},
		{"sin agent_id", func(_ shieldv1.EnrollRequest, r *shieldv1.EnrollResponse) { r.AgentID = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "a.db"), store.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			enr := &fakeEnroller{fn: func(req shieldv1.EnrollRequest) (shieldv1.EnrollResponse, error) {
				r := good(req)
				c.mut(req, &r)
				return r, nil
			}}
			_, err = Enroll(context.Background(), EnrollParams{ServerURL: "https://app.shield.test", Token: "tok"},
				EnrollDeps{Store: db, Protector: fake.Protector{}, Enroller: enr, Clock: fake.NewClock(t0), Logger: quietLog()})
			if err == nil {
				t.Fatal("debía rechazar la respuesta")
			}
			if _, ok, _ := db.LoadIdentity(); ok {
				t.Fatal("no debe quedar identidad guardada")
			}
		})
	}
}

// Con una política inicial que viola guardrails el agente queda enrolado
// (el token ya se usó), sin política cacheada y en sombra con defaults.
func TestEnrollWithGuardrailViolatingPolicy(t *testing.T) {
	ca, tenant := newTestCA(t), newTenant(t)
	db, _ := store.Open(filepath.Join(t.TempDir(), "a.db"), store.Options{})
	defer db.Close()
	bad := policyV(2)
	bad.Canaries.Enabled = false
	enr := &fakeEnroller{fn: func(req shieldv1.EnrollRequest) (shieldv1.EnrollResponse, error) {
		return shieldv1.EnrollResponse{AgentID: "a1", TenantID: "t1",
			CertPEM:    ca.issue(t, req.CSRPEM, "t1", "a1", t0.Add(-time.Hour), t0.Add(90*24*time.Hour)),
			CAChainPEM: ca.pem, AgentsURL: "https://agents.shield.test", TenantKeys: tenant.keys(),
			Policy: tenant.policy(t, bad, 2, t0), BreakglassSecret: breakglass()}, nil
	}}
	if _, err := Enroll(context.Background(), EnrollParams{ServerURL: "https://app.shield.test", Token: "tok"},
		EnrollDeps{Store: db, Protector: fake.Protector{}, Enroller: enr, Clock: fake.NewClock(t0), Logger: quietLog()}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := db.LoadPolicy(); ok {
		t.Fatal("una política que viola guardrails no se cachea")
	}
	recs, _ := db.AuditRecords()
	if len(recs) != 1 || recs[0].Entry.Kind != shieldv1.AuditPolicyRejectedGuardrail || recs[0].Entry.Detail["source"] != "enroll" {
		t.Fatalf("auditoría: %+v", recs)
	}
	if !strings.Contains(recs[0].Entry.Detail["rule"], "canar") {
		t.Fatalf("regla: %+v", recs[0].Entry.Detail)
	}
}
