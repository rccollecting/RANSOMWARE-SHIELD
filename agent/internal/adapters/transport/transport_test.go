package transport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// ------------------------------------------------------------ PKI de test

type pki struct {
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPEM    []byte
	pool     *x509.CertPool
	serverOK tls.Certificate // SAN 127.0.0.1 + localhost
	serverX  tls.Certificate // SAN otro.example (nombre equivocado)
	client   tls.Certificate
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Shield Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	p := &pki{caCert: ca, caKey: caKey, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pool: x509.NewCertPool()}
	p.pool.AddCert(ca)
	p.serverOK = p.leaf(t, 2, func(c *x509.Certificate) {
		c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		c.DNSNames = []string{"localhost"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	p.serverX = p.leaf(t, 3, func(c *x509.Certificate) {
		c.DNSNames = []string{"otro.example"}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	p.client = p.leaf(t, 4, func(c *x509.Certificate) {
		u, _ := url.Parse("urn:shield:agent:t1:a1")
		c.URIs = []*url.URL{u}
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
	return p
}

func (p *pki) leaf(t *testing.T, serial int64, f func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	f(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: k, Leaf: leaf}
}

// server levanta un HTTPS de test. mtls exige certificado de cliente de la CA.
func (p *pki) server(t *testing.T, cert tls.Certificate, mtls bool, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // los handshakes rechazados son esperados
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if mtls {
		s.TLS.ClientAuth = tls.RequireAndVerifyClientCert
		s.TLS.ClientCAs = p.pool
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func enrollHandler(t *testing.T, hits *atomic.Int32) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var req shieldv1.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Token != "tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(shieldv1.ErrorBody{Error: "token inválido", Code: "invalid_token"})
			return
		}
		_ = json.NewEncoder(w).Encode(shieldv1.EnrollResponse{AgentID: "a1", TenantID: "t1"})
	})
	return mux
}

// --------------------------------------------------------------- tests

func TestNormalizeBaseURL(t *testing.T) {
	ok := map[string]string{
		"https://app.dom":                   "https://app.dom",
		"https://app.dom/":                  "https://app.dom",
		"https://app.dom/api/v1":            "https://app.dom",
		"https://agents.dom/v1/":            "https://agents.dom",
		"https://agents.dom:8443/shield/v1": "https://agents.dom:8443/shield",
		" https://10.0.0.5 ":                "https://10.0.0.5",
	}
	for in, want := range ok {
		u, err := NormalizeBaseURL(in)
		if err != nil || u.String() != want {
			t.Errorf("%q -> %v %v, esperaba %s", in, u, err, want)
		}
	}
	for _, bad := range []string{"http://app.dom", "app.dom", "https://", "https://u:p@app.dom", "https://app.dom/?x=1", "https://app.dom/#f", "ftp://app.dom"} {
		if _, err := NormalizeBaseURL(bad); err == nil {
			t.Errorf("%q debía rechazarse", bad)
		}
	}
}

func TestParsePin(t *testing.T) {
	good := "sha256:" + strings.Repeat("ab", 32)
	if b, err := ParsePin(good); err != nil || len(b) != 32 {
		t.Fatalf("%v", err)
	}
	if b, err := ParsePin(strings.ToUpper(good)); err != nil || len(b) != 32 {
		t.Fatalf("mayúsculas: %v", err)
	}
	if b, err := ParsePin(""); err != nil || b != nil {
		t.Fatal("vacío = sin pin")
	}
	for _, bad := range []string{"ab" + strings.Repeat("0", 62), "sha1:" + strings.Repeat("0", 40), "sha256:zz", "sha256:" + strings.Repeat("0", 62)} {
		if _, err := ParsePin(bad); err == nil {
			t.Errorf("%q debía rechazarse", bad)
		}
	}
}

func TestEnrollTrust(t *testing.T) {
	p := newPKI(t)
	var hits atomic.Int32
	srv := p.server(t, p.serverOK, false, enrollHandler(t, &hits))
	other := newPKI(t)
	ctx := context.Background()

	cases := []struct {
		name  string
		trust TrustOptions
		ok    bool
	}{
		{"sin CA ni pin: el certificado autofirmado no verifica", TrustOptions{}, false},
		{"con --server-ca-file", TrustOptions{ServerCAPEM: p.caPEM}, true},
		{"con --ca-pin de la CA (sin archivo)", TrustOptions{CAPin: SPKIPin(p.caCert)}, true},
		{"con --ca-pin de la hoja del servidor", TrustOptions{CAPin: SPKIPin(p.serverOK.Leaf)}, true},
		{"CA correcta + pin equivocado", TrustOptions{ServerCAPEM: p.caPEM, CAPin: SPKIPin(other.caCert)}, false},
		{"pin equivocado solo", TrustOptions{CAPin: SPKIPin(other.caCert)}, false},
		{"CA de otro piloto", TrustOptions{ServerCAPEM: other.caPEM}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ec, err := NewEnrollClient(srv.URL+"/api/v1/", Options{Trust: c.trust, Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := ec.Enroll(ctx, shieldv1.EnrollRequest{Token: "tok"})
			if c.ok && (err != nil || resp.AgentID != "a1") {
				t.Fatalf("debía enrolar: %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("debía fallar la verificación del servidor")
			}
		})
	}

	// Token inválido: error con código del contrato.
	ec, _ := NewEnrollClient(srv.URL, Options{Trust: TrustOptions{ServerCAPEM: p.caPEM}})
	_, err := ec.Enroll(ctx, shieldv1.EnrollRequest{Token: "otro"})
	var se *ports.StatusError
	if !errors.As(err, &se) || se.Status != 401 || se.Code != "invalid_token" || se.Temporary() {
		t.Fatalf("esperaba 401 invalid_token, obtuve %v", err)
	}
}

func TestPinStillChecksHostName(t *testing.T) {
	p := newPKI(t)
	var hits atomic.Int32
	srv := p.server(t, p.serverX, false, enrollHandler(t, &hits))
	for _, trust := range []TrustOptions{{CAPin: SPKIPin(p.caCert)}, {ServerCAPEM: p.caPEM}, {CAPin: SPKIPin(p.serverX.Leaf)}} {
		ec, _ := NewEnrollClient(srv.URL, Options{Trust: trust, Timeout: 5 * time.Second})
		if _, err := ec.Enroll(context.Background(), shieldv1.EnrollRequest{Token: "tok"}); err == nil {
			t.Fatalf("un certificado para otro.example no sirve para 127.0.0.1 (trust %+v)", trust)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("no debía llegar ningún pedido")
	}
}

func agentMux(t *testing.T, status *atomic.Int32) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || len(r.TLS.PeerCertificates[0].URIs) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if s := status.Load(); s != 0 {
			w.WriteHeader(int(s))
			_ = json.NewEncoder(w).Encode(shieldv1.ErrorBody{Error: "ocupado", Code: "unavailable"})
			return
		}
		_ = json.NewEncoder(w).Encode(shieldv1.HeartbeatResponse{ServerTime: time.Now().UTC(), PolicySeq: 3})
	})
	mux.HandleFunc("POST /v1/agent/events", func(w http.ResponseWriter, r *http.Request) {
		if s := status.Load(); s != 0 {
			w.WriteHeader(int(s))
			return
		}
		var b shieldv1.EventBatch
		_ = json.NewDecoder(r.Body).Decode(&b)
		_ = json.NewEncoder(w).Encode(shieldv1.EventBatchResult{Accepted: len(b.Events)})
	})
	mux.HandleFunc("GET /v1/agent/commands", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"commands":[]}`))
	})
	return mux
}

func TestAgentClientMTLS(t *testing.T) {
	p := newPKI(t)
	var status atomic.Int32
	srv := p.server(t, p.serverOK, true, agentMux(t, &status))
	ctx := context.Background()
	// agents_url como lo da el servidor: con /v1 (servers del OpenAPI).
	ac, err := NewAgentClient(srv.URL+"/v1", Options{Trust: TrustOptions{ServerCAPEM: p.caPEM}, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ac.Heartbeat(ctx, shieldv1.HeartbeatRequest{}); err == nil {
		t.Fatal("sin certificado de cliente el servidor debe rechazar")
	}
	ac.SetClientCertificate(p.client)
	hb, err := ac.Heartbeat(ctx, shieldv1.HeartbeatRequest{AgentVersion: "t"})
	if err != nil || hb.PolicySeq != 3 {
		t.Fatalf("heartbeat con mTLS: %+v %v", hb, err)
	}
	res, err := ac.SendEvents(ctx, shieldv1.EventBatch{Events: make([]shieldv1.AgentEvent, 3)})
	if err != nil || res.Accepted != 3 {
		t.Fatalf("eventos: %+v %v", res, err)
	}
	if cmds, err := ac.FetchCommands(ctx); err != nil || len(cmds) != 0 {
		t.Fatalf("comandos: %v %v", cmds, err)
	}
	if _, err := ac.SendEvents(ctx, shieldv1.EventBatch{Events: make([]shieldv1.AgentEvent, 501)}); err == nil {
		t.Fatal("lotes de más de 500 no se mandan")
	}

	// 503: error temporario (el outbox conserva la cola).
	status.Store(503)
	_, err = ac.SendEvents(ctx, shieldv1.EventBatch{Events: make([]shieldv1.AgentEvent, 1)})
	var se *ports.StatusError
	if !errors.As(err, &se) || !se.Temporary() || se.Poison() {
		t.Fatalf("503 debía ser temporario: %v", err)
	}
	status.Store(422)
	_, err = ac.SendEvents(ctx, shieldv1.EventBatch{Events: make([]shieldv1.AgentEvent, 1)})
	if !errors.As(err, &se) || se.Temporary() || !se.Poison() {
		t.Fatalf("422 debía ser contenido rechazado: %v", err)
	}
	status.Store(0)

	// Certificado de cliente de otra CA: rechazado.
	ac.SetClientCertificate(newPKI(t).client)
	if _, err := ac.Heartbeat(ctx, shieldv1.HeartbeatRequest{}); err == nil {
		t.Fatal("certificado de otra CA debía rechazarse")
	}
}

func TestTimeout(t *testing.T) {
	p := newPKI(t)
	block := make(chan struct{})
	srv := p.server(t, p.serverOK, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(block) }) // corre antes que srv.Close (orden LIFO)
	ec, _ := NewEnrollClient(srv.URL, Options{Trust: TrustOptions{ServerCAPEM: p.caPEM}, Timeout: 300 * time.Millisecond})
	start := time.Now()
	if _, err := ec.Enroll(context.Background(), shieldv1.EnrollRequest{Token: "tok"}); err == nil {
		t.Fatal("debía vencer el timeout")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("el timeout no se respetó")
	}
}
