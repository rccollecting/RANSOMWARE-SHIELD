//go:build integration

package integration

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/adapters/cryptox"
	"github.com/rccollecting/ransomware-shield/server/internal/adapters/httpapi"
	"github.com/rccollecting/ransomware-shield/server/internal/adapters/pki"
	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	svc    *app.Services
	clk    *clock
	ca     *pki.CA
	app    *httptest.Server
	agents *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	clk := &clock{t: time.Now().UTC()}
	key, err := cryptox.ParseMasterKey([]byte(cryptox.GenerateMasterKey()))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := cryptox.NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pki.Generate(clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA(pki.CertPEM(b.RootCert.Raw), pki.CertPEM(b.IssuingCert.Raw), b.IssuingKey)
	if err != nil {
		t.Fatal(err)
	}
	hasher := cryptox.NewHasher(cryptox.Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	svc := app.NewServices(app.Settings{Dev: true, HeartbeatSeconds: 15, PublicIPs: []string{"203.0.113.10"}, AgentsURL: "https://agents.test"},
		appDB, clk, sealer, hasher, ca, quiet)
	h := httpapi.New(svc, httpapi.Options{Dev: true, AgentAuthMode: app.AgentAuthProxyHeader, Log: quiet,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("::1/128")}})
	e := &env{svc: svc, clk: clk, ca: ca, app: httptest.NewServer(h.AppHandler()), agents: httptest.NewServer(h.AgentHandler())}
	t.Cleanup(func() { e.app.Close(); e.agents.Close() })
	return e
}

// ---------- cliente web ----------

type web struct {
	t      *testing.T
	e      *env
	c      *http.Client
	csrf   string
	secret string
}

func (e *env) web(t *testing.T) *web {
	jar, _ := cookiejar.New(nil)
	return &web{t: t, e: e, c: &http.Client{Jar: jar}}
}

type resp struct {
	status int
	body   []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("JSON inválido (%d): %s", r.status, r.body)
	}
}

func (r resp) code(t *testing.T) string {
	t.Helper()
	var eb struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.body, &eb)
	return eb.Code
}

func send(t *testing.T, c *http.Client, method, url string, body any, hdr map[string]string) resp {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{status: res.StatusCode, body: b}
}

// do manda una solicitud con sesión y CSRF (sin TOTP).
func (w *web) do(method, path string, body any) resp {
	w.t.Helper()
	return send(w.t, w.c, method, w.e.app.URL+"/api/v1"+path, body, map[string]string{"X-CSRF-Token": w.csrf})
}

// totp avanza el reloj un paso y devuelve el código vigente (anti-reuso).
func (w *web) totp() string {
	w.e.clk.Add(30 * time.Second)
	code, err := domain.TOTPCode(w.secret, domain.TOTPStep(w.e.clk.Now()), domain.TOTPDigits)
	if err != nil {
		w.t.Fatal(err)
	}
	return code
}

// sensitive manda una mutación con CSRF y re-autenticación TOTP.
func (w *web) sensitive(method, path string, body any) resp {
	w.t.Helper()
	return send(w.t, w.c, method, w.e.app.URL+"/api/v1"+path, body, map[string]string{"X-CSRF-Token": w.csrf, "X-TOTP-Code": w.totp()})
}

// login hace contraseña + enrolamiento TOTP (primer ingreso).
func (w *web) login(email, password string) {
	w.t.Helper()
	r := send(w.t, w.c, "POST", w.e.app.URL+"/api/v1/auth/login", map[string]string{"email": email, "password": password}, nil)
	if r.status != 200 {
		w.t.Fatalf("login %s: %d %s", email, r.status, r.body)
	}
	var lr struct{ Next string }
	r.json(w.t, &lr)
	if lr.Next != "totp_enroll" {
		w.t.Fatalf("primer login debería pedir enrolar TOTP, pidió %q", lr.Next)
	}
	r = send(w.t, w.c, "GET", w.e.app.URL+"/api/v1/auth/totp/enroll", nil, nil)
	var st struct {
		Secret     string `json:"secret"`
		OTPAuthURL string `json:"otpauth_url"`
	}
	r.json(w.t, &st)
	if st.Secret == "" || st.OTPAuthURL == "" {
		w.t.Fatalf("enroll start: %s", r.body)
	}
	w.secret = st.Secret
	r = send(w.t, w.c, "POST", w.e.app.URL+"/api/v1/auth/totp/enroll", map[string]string{"code": w.totp()}, nil)
	if r.status != 200 {
		w.t.Fatalf("enroll confirm: %d %s", r.status, r.body)
	}
	var me struct {
		User struct {
			TOTPEnrolled bool `json:"totp_enrolled"`
		} `json:"user"`
		CSRFToken string `json:"csrf_token"`
	}
	r.json(w.t, &me)
	if !me.User.TOTPEnrolled || me.CSRFToken == "" {
		w.t.Fatalf("me tras enrolar: %s", r.body)
	}
	w.csrf = me.CSRFToken
}

// ---------- agente ----------

type agent struct {
	t       *testing.T
	e       *env
	key     *ecdsa.PrivateKey
	certDER []byte
	id      string
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func certDER(t *testing.T, certPEM string) []byte {
	t.Helper()
	b, _ := pem.Decode([]byte(certPEM))
	if b == nil {
		t.Fatalf("cert PEM inválido")
	}
	return b.Bytes
}

func (a *agent) do(method, path string, body any) resp {
	a.t.Helper()
	return send(a.t, http.DefaultClient, method, a.e.agents.URL+path, body,
		map[string]string{httpapi.ClientCertHeader: base64.StdEncoding.EncodeToString(a.certDER)})
}

func heartbeatBody(level string, score int) map[string]any {
	return map[string]any{"agent_version": "1.0.0", "hostname": "PC-01", "os_version": "Windows 11 23H2",
		"policy_version_applied": 1, "policy_seq_applied": 1, "killswitch_epoch_applied": 0, "mode_effective": "shadow",
		"isolation_state": "none", "score": score, "level": level, "max_score_24h": score,
		"sensors": map[string]string{"etw": "ok"}, "skipped_canary_locations": []string{}, "outbox_pending": 0}
}
