package natsx_test

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/app"
)

func TestValidateURL(t *testing.T) {
	ok := map[string]string{
		"wss://agents.example.com/nats": "agents.example.com",
		"wss://127.0.0.1:8443":          "127.0.0.1",
	}
	for raw, host := range ok {
		got, err := natsx.ValidateURL(raw)
		if err != nil || got != host {
			t.Errorf("ValidateURL(%q) = %q, %v; want %q", raw, got, err, host)
		}
	}
	// No plaintext fallback: only wss is accepted.
	for _, raw := range []string{"ws://agents.example.com/nats", "nats://agents.example.com:4222",
		"tls://agents.example.com:4222", "https://agents.example.com", "agents.example.com", "wss://", ""} {
		if _, err := natsx.ValidateURL(raw); err == nil {
			t.Errorf("ValidateURL(%q) accepted", raw)
		}
	}
	if _, err := natsx.ValidateURL("ws://x"); !errors.Is(err, natsx.ErrInsecureURL) {
		t.Errorf("ws:// error = %v, want ErrInsecureURL", err)
	}
}

type certCreds struct {
	natsx.Credentials
	cert *tls.Certificate
}

func (c certCreds) ClientCertificate() (*tls.Certificate, error) {
	if c.cert == nil {
		return nil, errors.New("no client certificate")
	}
	return c.cert, nil
}

// tlsRig is a TLS server shaped like the agents endpoint: it presents a cert
// for a host name and requires a client certificate from the agent CA.
type tlsRig struct {
	addr      string
	serverCA  *testCA
	serverPin string
	agentCA   *testCA
	agentCert tls.Certificate
}

func startTLS(t *testing.T) *tlsRig {
	t.Helper()
	r := &tlsRig{serverCA: newCA(t, "server-ca"), agentCA: newCA(t, "agent-ca")}
	srv := r.serverCA.issue(t, "agents", x509.ExtKeyUsageServerAuth, []string{"agents.example.com"}, net.ParseIP("127.0.0.1"))
	r.agentCert = r.agentCA.issue(t, "agent", x509.ExtKeyUsageClientAuth, nil).tlsCert(t)
	pool := x509.NewCertPool()
	pool.AddCert(r.agentCA.cert)
	// The server chain carries its CA, as Caddy does with a private chain.
	chain := srv.tlsCert(t)
	chain.Certificate = append(chain.Certificate, r.serverCA.cert.Raw)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{chain}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 1)
				if _, err := c.Read(buf); err == nil {
					_, _ = c.Write([]byte("k"))
				}
			}()
		}
	}()
	r.addr = ln.Addr().String()
	r.serverPin = app.SPKIPin(r.serverCA.cert)
	return r
}

// roundTrip dials and exchanges one byte so a server-side client-cert refusal
// (which TLS 1.3 reports on first read) is observed too.
func (r *tlsRig) roundTrip(cfg *tls.Config) error {
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := tls.DialWithDialer(&d, "tcp", r.addr, cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		return err
	}
	_, err = c.Read(make([]byte, 1))
	return err
}

func TestTLSConfigPinnedMutualTLS(t *testing.T) {
	r := startTLS(t)
	creds := certCreds{cert: &r.agentCert}

	cfg, err := natsx.NewTLSConfig("agents.example.com", r.serverPin, creds)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.roundTrip(cfg); err != nil {
		t.Fatalf("pinned mTLS: %v", err)
	}
	// Current and backup pins: any one anchoring the chain is enough.
	cfg, _ = natsx.NewTLSConfig("agents.example.com", "sha256/"+app.SPKIPin(r.agentCA.cert)+", "+r.serverPin, creds)
	if err := r.roundTrip(cfg); err != nil {
		t.Fatalf("pin list: %v", err)
	}
	// An IP endpoint verifies against the host from the URL, not the SNI.
	cfg, _ = natsx.NewTLSConfig("127.0.0.1", r.serverPin, creds)
	if err := r.roundTrip(cfg); err != nil {
		t.Fatalf("ip host: %v", err)
	}
}

func TestTLSConfigRefusesWrongServer(t *testing.T) {
	r := startTLS(t)
	creds := certCreds{cert: &r.agentCert}

	cfg, _ := natsx.NewTLSConfig("agents.example.com", app.SPKIPin(r.agentCA.cert), creds)
	if err := r.roundTrip(cfg); !errors.Is(err, app.ErrPinMismatch) {
		t.Errorf("wrong pin: err = %v, want ErrPinMismatch", err)
	}
	cfg, _ = natsx.NewTLSConfig("other.example.com", r.serverPin, creds)
	if err := r.roundTrip(cfg); !errors.Is(err, app.ErrServerIdentity) {
		t.Errorf("wrong host: err = %v, want ErrServerIdentity", err)
	}
	// No pin means the system roots: the private test CA must NOT be trusted,
	// and there is no insecure fallback.
	cfg, _ = natsx.NewTLSConfig("agents.example.com", "", creds)
	if err := r.roundTrip(cfg); err == nil {
		t.Error("unpinned config trusted a private CA")
	}
	if _, err := natsx.NewTLSConfig("agents.example.com", "not-a-pin", creds); !errors.Is(err, app.ErrBadPin) {
		t.Errorf("bad pin: err = %v, want ErrBadPin", err)
	}
}

func TestTLSConfigClientCertificateIsMandatory(t *testing.T) {
	r := startTLS(t)
	cfg, _ := natsx.NewTLSConfig("agents.example.com", r.serverPin, certCreds{})
	if err := r.roundTrip(cfg); err == nil {
		t.Error("connected without a client certificate")
	}
	other := newCA(t, "other-ca").issue(t, "intruder", x509.ExtKeyUsageClientAuth, nil).tlsCert(t)
	cfg, _ = natsx.NewTLSConfig("agents.example.com", r.serverPin, certCreds{cert: &other})
	if err := r.roundTrip(cfg); err == nil {
		t.Error("a certificate from another CA was accepted")
	}
}
