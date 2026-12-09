package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func authWithProxies(t *testing.T, cidrs string) *Auth {
	t.Helper()
	p, err := ParseCIDRs(cidrs)
	if err != nil {
		t.Fatal(err)
	}
	return &Auth{TrustedProxies: p}
}

func reqFrom(peer string, xff ...string) *http.Request {
	r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	r.RemoteAddr = peer
	for _, h := range xff {
		r.Header.Add("X-Forwarded-For", h)
	}
	return r
}

func TestClientIPIgnoresForwardedForFromUntrustedPeers(t *testing.T) {
	// Nothing trusted (the default): the header is attacker-controlled.
	a := authWithProxies(t, "")
	if got := a.clientIP(reqFrom("203.0.113.7:5555", "1.2.3.4")); got != "203.0.113.7" {
		t.Errorf("no trusted proxies: got %s, want the peer 203.0.113.7", got)
	}
	// Trusted proxies configured, but the peer is somebody else reaching the API directly.
	a = authWithProxies(t, "10.0.0.0/8")
	if got := a.clientIP(reqFrom("203.0.113.7:5555", "10.0.0.9, 1.2.3.4")); got != "203.0.113.7" {
		t.Errorf("spoofed header from an untrusted peer: got %s, want 203.0.113.7", got)
	}
}

func TestClientIPUsesForwardedForFromATrustedPeer(t *testing.T) {
	a := authWithProxies(t, "10.0.0.0/8, 2001:db8::/32")
	if got := a.clientIP(reqFrom("10.1.2.3:443", "198.51.100.20")); got != "198.51.100.20" {
		t.Errorf("trusted peer: got %s, want 198.51.100.20", got)
	}
	if got := a.clientIP(reqFrom("[2001:db8::1]:443", "2001:4860::8888")); got != "2001:4860::8888" {
		t.Errorf("trusted ipv6 peer: got %s, want 2001:4860::8888", got)
	}
	if got := a.clientIP(reqFrom("10.1.2.3:443")); got != "10.1.2.3" {
		t.Errorf("trusted peer without header: got %s, want the peer", got)
	}
}

func TestClientIPTakesTheRightmostUntrustedEntryOfAProxyChain(t *testing.T) {
	a := authWithProxies(t, "10.0.0.0/8")
	// client -> edge proxy (10.0.0.5) -> caddy (10.0.0.6, the peer)
	if got := a.clientIP(reqFrom("10.0.0.6:443", "198.51.100.20, 10.0.0.5")); got != "198.51.100.20" {
		t.Errorf("chain: got %s, want 198.51.100.20", got)
	}
	// A client that prepends a fake address cannot displace the real one.
	if got := a.clientIP(reqFrom("10.0.0.6:443", "9.9.9.9, 198.51.100.20, 10.0.0.5")); got != "198.51.100.20" {
		t.Errorf("client-forged prefix: got %s, want 198.51.100.20", got)
	}
	// Several header lines count as one list.
	if got := a.clientIP(reqFrom("10.0.0.6:443", "9.9.9.9", "198.51.100.20, 10.0.0.5")); got != "198.51.100.20" {
		t.Errorf("two header lines: got %s, want 198.51.100.20", got)
	}
	// Only trusted entries: nothing better than the peer.
	if got := a.clientIP(reqFrom("10.0.0.6:443", "10.0.0.5, 10.0.0.4")); got != "10.0.0.6" {
		t.Errorf("all trusted: got %s, want the peer 10.0.0.6", got)
	}
	// An unparsable entry from the right is not trusted data: fall back to the peer.
	if got := a.clientIP(reqFrom("10.0.0.6:443", "198.51.100.20, not-an-ip")); got != "10.0.0.6" {
		t.Errorf("garbage entry: got %s, want the peer 10.0.0.6", got)
	}
}

func TestParseCIDRs(t *testing.T) {
	if p, err := ParseCIDRs(""); err != nil || len(p) != 0 {
		t.Errorf("empty = %v, %v; want none", p, err)
	}
	if p, err := ParseCIDRs(" 10.0.0.0/8 ,172.16.0.0/12,"); err != nil || len(p) != 2 {
		t.Errorf("two cidrs = %v, %v", p, err)
	}
	for _, bad := range []string{"10.0.0.1", "10.0.0.0/33", "nope"} {
		_, err := ParseCIDRs(bad)
		if err == nil || !strings.Contains(err.Error(), "SHIELD_TRUSTED_PROXIES") {
			t.Errorf("%q: err = %v, want an error naming SHIELD_TRUSTED_PROXIES", bad, err)
		}
	}
}
