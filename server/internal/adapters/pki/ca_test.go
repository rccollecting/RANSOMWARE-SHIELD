package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func newChain(t *testing.T) (root, issuing *CA) {
	t.Helper()
	root, err := NewRootCA(t0)
	if err != nil {
		t.Fatal(err)
	}
	issuing, err = NewIssuingCA(root, t0)
	if err != nil {
		t.Fatal(err)
	}
	return root, issuing
}

func agentKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}

func TestCAHierarchy(t *testing.T) {
	t.Parallel()
	root, issuing := newChain(t)
	for name, ca := range map[string]*CA{"root": root, "issuing": issuing} {
		if !ca.Cert.IsCA || !ca.Cert.BasicConstraintsValid {
			t.Errorf("%s: not a CA", name)
		}
		if ca.Key.Curve != elliptic.P256() {
			t.Errorf("%s: curve %v, want P-256", name, ca.Key.Curve)
		}
	}
	if root.Cert.Equal(issuing.Cert) || root.Key.Equal(issuing.Key) {
		t.Error("issuing CA must be a separate certificate and key")
	}
	if err := issuing.Cert.CheckSignatureFrom(root.Cert); err != nil {
		t.Errorf("issuing not signed by root: %v", err)
	}
	if issuing.Cert.MaxPathLen != 0 || !issuing.Cert.MaxPathLenZero {
		t.Error("issuing CA must not be able to create sub CAs")
	}
}

func TestIssueAgentCert(t *testing.T) {
	t.Parallel()
	_, issuing := newChain(t)
	der, err := issuing.IssueAgentCert("t-1", "a-1", agentKey(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.NotAfter.Sub(cert.NotBefore); got < 30*24*time.Hour || got > 30*24*time.Hour+time.Hour {
		t.Errorf("validity %v, want 30 days (plus skew allowance)", got)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:shield:tenant:t-1:agent:a-1" {
		t.Errorf("SAN URIs = %v", cert.URIs)
	}
	if cert.IsCA {
		t.Error("agent certificate must not be a CA")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("ExtKeyUsage = %v, want only ClientAuth", cert.ExtKeyUsage)
	}
}

func TestIssueAgentCertRejectsBadIdentity(t *testing.T) {
	t.Parallel()
	_, issuing := newChain(t)
	for _, c := range [][2]string{{"", "a"}, {"t", ""}, {"t:evil", "a"}, {"t", "a:evil"}, {"t", "a/b"}} {
		if _, err := issuing.IssueAgentCert(c[0], c[1], agentKey(t), t0); err == nil {
			t.Errorf("identity %q/%q accepted", c[0], c[1])
		}
	}
}

func TestVerifyAgentCert(t *testing.T) {
	t.Parallel()
	root, issuing := newChain(t)
	der, err := issuing.IssueAgentCert("t-1", "a-1", agentKey(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(root.Cert, issuing.Cert, nil)

	id, err := v.Verify(der, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if id.TenantID != "t-1" || id.AgentID != "a-1" {
		t.Errorf("identity = %+v", id)
	}

	if _, err := v.Verify(der, t0.Add(31*24*time.Hour)); err == nil {
		t.Error("expired certificate accepted")
	}
}

func TestVerifyRejectsRevokedAndForeignCerts(t *testing.T) {
	t.Parallel()
	root, issuing := newChain(t)
	der, err := issuing.IssueAgentCert("t-1", "a-1", agentKey(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)

	revoked := NewRevocations()
	v := NewVerifier(root.Cert, issuing.Cert, revoked)
	if _, err := v.Verify(der, t0.Add(time.Hour)); err != nil {
		t.Fatalf("not revoked yet: %v", err)
	}
	revoked.Revoke(cert.SerialNumber)
	if _, err := v.Verify(der, t0.Add(time.Hour)); !errors.Is(err, ErrRevoked) {
		t.Errorf("revoked certificate: err = %v, want ErrRevoked", err)
	}

	otherRoot, otherIssuing := newChain(t)
	foreign, err := otherIssuing.IssueAgentCert("t-1", "a-1", agentKey(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewVerifier(root.Cert, issuing.Cert, nil).Verify(foreign, t0.Add(time.Hour)); err == nil {
		t.Error("certificate from another PKI accepted")
	}
	_ = otherRoot
}

func TestVerifyRejectsCACertAsAgent(t *testing.T) {
	t.Parallel()
	root, issuing := newChain(t)
	v := NewVerifier(root.Cert, issuing.Cert, nil)
	if _, err := v.Verify(issuing.Cert.Raw, t0.Add(time.Hour)); err == nil {
		t.Error("a CA certificate was accepted as an agent identity")
	}
}

func TestCARoundTripThroughSealedKey(t *testing.T) {
	t.Parallel()
	mk := masterKey(t)
	_, issuing := newChain(t)
	sealed, err := issuing.SealKey(mk, PurposeIssuingCA)
	if err != nil {
		t.Fatal(err)
	}
	back, err := LoadCA(issuing.Cert.Raw, sealed, mk, PurposeIssuingCA)
	if err != nil {
		t.Fatal(err)
	}
	if !back.Key.Equal(issuing.Key) {
		t.Error("loaded key differs")
	}
	if _, err := LoadCA(issuing.Cert.Raw, sealed, mk, PurposeRootCA); err == nil {
		t.Error("issuing CA key loaded under the root purpose")
	}
}
