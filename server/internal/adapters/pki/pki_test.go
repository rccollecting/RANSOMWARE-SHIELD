package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net/url"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

const (
	tenant = "11111111-1111-4111-8111-111111111111"
	agent  = "22222222-2222-4222-8222-222222222222"
)

func newCA(t *testing.T) (*CA, *Bundle) {
	t.Helper()
	b, err := Generate(now)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := NewCA(CertPEM(b.RootCert.Raw), CertPEM(b.IssuingCert.Raw), b.IssuingKey)
	if err != nil {
		t.Fatal(err)
	}
	return ca, b
}

func csr(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc-01"},
		URIs: []*url.URL{{Scheme: "urn", Opaque: "shield:tenant:otro:agent:otro"}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func derOf(t *testing.T, certPEM []byte) []byte {
	b, _ := pem.Decode(certPEM)
	if b == nil {
		t.Fatal("PEM inválido")
	}
	return b.Bytes
}

func TestIssueAndVerifyAgentCert(t *testing.T) {
	ca, _ := newCA(t)
	ic, err := ca.IssueAgentCert(csr(t, p256(t)), tenant, agent, now)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(derOf(t, ic.CertPEM))
	if cert.NotAfter.Sub(now) > AgentCertValidity || len(cert.URIs) != 1 || cert.URIs[0].String() != AgentURI(tenant, agent) {
		t.Fatalf("certificado inesperado: notAfter=%s uris=%v", cert.NotAfter, cert.URIs)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || cert.IsCA {
		t.Fatal("el certificado de agente debe ser solo ClientAuth")
	}
	id, err := ca.VerifyAgentCert(derOf(t, ic.CertPEM), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if id.TenantID != tenant || id.AgentID != agent || id.Serial != ic.Serial {
		t.Fatalf("identidad inesperada: %+v", id)
	}
	if _, err := ca.VerifyAgentCert(derOf(t, ic.CertPEM), now.Add(31*24*time.Hour)); !errors.Is(err, ErrCertExpired) {
		t.Fatalf("vencido: %v", err)
	}
	if len(ca.ChainPEM()) == 0 {
		t.Fatal("cadena vacía")
	}
}

func TestRejectsOtherCAAndBadKeys(t *testing.T) {
	ca, _ := newCA(t)
	other, _ := newCA(t)
	ic, err := other.IssueAgentCert(csr(t, p256(t)), tenant, agent, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.VerifyAgentCert(derOf(t, ic.CertPEM), now); !errors.Is(err, ErrCertChain) {
		t.Fatalf("certificado de otra CA: %v", err)
	}
	if _, err := ca.VerifyAgentCert([]byte("basura"), now); err == nil {
		t.Fatal("DER basura aceptado")
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := ca.IssueAgentCert(csr(t, k384), tenant, agent, now); !errors.Is(err, ErrCSRKey) {
		t.Fatalf("P-384: %v", err)
	}
	krsa, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := ca.IssueAgentCert(csr(t, krsa), tenant, agent, now); !errors.Is(err, ErrCSRKey) {
		t.Fatalf("RSA: %v", err)
	}
	if _, err := ca.IssueAgentCert([]byte("no es un csr"), tenant, agent, now); err == nil {
		t.Fatal("CSR basura aceptado")
	}
}

func TestRejectsCertWithoutAgentURI(t *testing.T) {
	ca, b := newCA(t)
	key := p256(t)
	tmpl := &x509.Certificate{SerialNumber: randomSerial(), Subject: pkix.Name{CommonName: "x"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, b.IssuingCert, &key.PublicKey, b.IssuingKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.VerifyAgentCert(der, now); !errors.Is(err, ErrCertSAN) {
		t.Fatalf("sin SAN URI: %v", err)
	}
	if _, _, ok := ParseAgentURI("urn:shield:tenant:" + tenant + ":agent:no-uuid"); ok {
		t.Fatal("URI con agent inválido aceptada")
	}
	if tn, ag, ok := ParseAgentURI(AgentURI(tenant, agent)); !ok || tn != tenant || ag != agent {
		t.Fatal("URI válida rechazada")
	}
}

func TestNewCARejectsMismatchedKey(t *testing.T) {
	_, b := newCA(t)
	if _, err := NewCA(CertPEM(b.RootCert.Raw), CertPEM(b.IssuingCert.Raw), p256(t)); err == nil {
		t.Fatal("clave que no corresponde aceptada")
	}
	keyPEM, err := MarshalKeyPEM(b.IssuingKey)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKeyPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewCA(CertPEM(b.RootCert.Raw), CertPEM(b.IssuingCert.Raw), k); err != nil {
		t.Fatal(err)
	}
	if _, _, err := IssueServerCert(b.RootCert, b.RootKey, []string{"localhost", "127.0.0.1"}, now); err != nil {
		t.Fatal(err)
	}
}
