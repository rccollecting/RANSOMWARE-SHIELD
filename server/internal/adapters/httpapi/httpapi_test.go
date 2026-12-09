package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

func testServer(mode string) *Server {
	return New(nil, Options{AgentAuthMode: mode, TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/24")}})
}

func TestStatusMapping(t *testing.T) {
	cases := []struct {
		code domain.ErrorCode
		c    errCtx
		want int
	}{
		{domain.CodeUnauthorized, ctxSession, 401},
		{domain.CodeTOTPRequired, ctxSession, 403},
		{domain.CodeTOTPInvalid, ctxSession, 403},
		{domain.CodeTOTPInvalid, ctxLogin, 401},
		{domain.CodeCSRF, ctxSession, 403},
		{domain.CodeForbidden, ctxSession, 403},
		{domain.CodeNotFound, ctxSession, 404},
		{domain.CodeValidation, ctxSession, 400},
		{domain.CodeGuardrail, ctxSession, 422},
		{domain.CodeE1NotAllowed, ctxSession, 422},
		{domain.CodeLocked, ctxLogin, 423},
		{domain.CodeRateLimited, ctxLogin, 429},
		{domain.CodeConflict, ctxSession, 409},
	}
	for _, c := range cases {
		if got := statusFor(c.code, c.c); got != c.want {
			t.Errorf("%s: %d, want %d", c.code, got, c.want)
		}
	}
}

func TestClientIPTrustsOnlyProxies(t *testing.T) {
	s := testServer(app.AgentAuthProxyHeader)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.5")
	if ip := s.clientIP(r); ip != "198.51.100.7" {
		t.Fatalf("detrás de proxy: %s", ip)
	}
	r.RemoteAddr = "203.0.113.9:5555"
	if ip := s.clientIP(r); ip != "203.0.113.9" {
		t.Fatalf("sin proxy de confianza se ignora X-Forwarded-For: %s", ip)
	}
}

func TestAgentCertHeaderOnlyFromTrustedProxy(t *testing.T) {
	s := testServer(app.AgentAuthProxyHeader)
	der := []byte{0x30, 0x82, 0x01}
	r := httptest.NewRequest(http.MethodGet, "/v1/agent/policy", nil)
	r.Header.Set(ClientCertHeader, base64.StdEncoding.EncodeToString(der))
	r.RemoteAddr = "127.0.0.1:5555"
	if got := s.agentCert(r); string(got) != string(der) {
		t.Fatal("el header desde el proxy de confianza debería aceptarse")
	}
	r.RemoteAddr = "198.51.100.7:5555"
	if got := s.agentCert(r); got != nil {
		t.Fatal("el header desde una IP que no es proxy de confianza debe ignorarse")
	}
	d := testServer(app.AgentAuthDirectMTLS)
	r.RemoteAddr = "127.0.0.1:5555"
	if got := d.agentCert(r); got != nil {
		t.Fatal("en direct-mtls el header no cuenta")
	}
}

func TestCSVSafe(t *testing.T) {
	if csvSafe("=cmd()") != "'=cmd()" || csvSafe("oficina") != "oficina" {
		t.Fatal("csvSafe")
	}
}
