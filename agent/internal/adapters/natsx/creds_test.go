package natsx_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/nats-io/nkeys"

	"ransomware-shield/agent/internal/adapters/fake"
	"ransomware-shield/agent/internal/adapters/natsx"
	"ransomware-shield/agent/internal/app"
)

var installID = []byte("install-1")

func sealedCreds(t *testing.T) (*natsx.SealedCredentials, ed25519.PublicKey, leaf) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed)
	var s fake.Sealer
	sealedSeed, err := s.Seal([]byte(app.EncodeNKeySeed(seed)), installID)
	if err != nil {
		t.Fatal(err)
	}
	l := newCA(t, "agent-ca").issue(t, "agent", x509.ExtKeyUsageClientAuth, nil)
	kder, _ := x509.MarshalECPrivateKey(l.key) // enrollment seals the DER, not PEM
	sealedKey, _ := s.Seal(kder, installID)
	return &natsx.SealedCredentials{
		Sealer: s, InstallID: installID, JWT: "header.payload.sig", CertPEM: string(l.certPEM),
		SealedNKeySeed: sealedSeed, SealedTLSKey: sealedKey,
	}, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), l
}

func TestSealedCredentialsSignWithTheEnrolledNKey(t *testing.T) {
	c, pub, _ := sealedCreds(t)
	jwt, err := c.UserJWT()
	if err != nil || jwt != "header.payload.sig" {
		t.Fatalf("UserJWT = %q, %v", jwt, err)
	}
	nonce := []byte("server-nonce-1")
	sig, err := c.Sign(nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, nonce, sig) {
		t.Error("signature does not verify with the enrolled public key")
	}
	// The same seed must also be a valid NATS user seed.
	pk := app.EncodeNKeyPublic(pub)
	kp, _ := nkeys.FromPublicKey(pk)
	if err := kp.Verify(nonce, sig); err != nil {
		t.Errorf("nkeys verify: %v", err)
	}
}

func TestSealedCredentialsClientCertificate(t *testing.T) {
	c, _, l := sealedCreds(t)
	cert, err := c.ClientCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) != 1 || string(cert.Certificate[0]) != string(l.der) {
		t.Error("client certificate is not the enrolled one")
	}
}

func TestSealedCredentialsFailWithAnotherInstall(t *testing.T) {
	c, _, _ := sealedCreds(t)
	c.InstallID = []byte("install-2")
	if _, err := c.Sign([]byte("n")); err == nil {
		t.Error("Sign opened a blob sealed for another install")
	}
	if _, err := c.ClientCertificate(); err == nil {
		t.Error("ClientCertificate opened a blob sealed for another install")
	}
}
