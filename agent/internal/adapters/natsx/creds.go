package natsx

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/nats-io/nkeys"

	"ransomware-shield/agent/internal/ports"
)

// SealedCredentials implements Credentials over the material enrollment
// stored. The seed and the TLS key stay sealed: each use opens them, uses
// them and wipes the plain copy. Errors never carry the material.
type SealedCredentials struct {
	Sealer         ports.SecretSealer
	InstallID      []byte
	JWT            string
	CertPEM        string
	SealedNKeySeed []byte
	SealedTLSKey   []byte
}

var _ Credentials = (*SealedCredentials)(nil)

// UserJWT implements Credentials.
func (c *SealedCredentials) UserJWT() (string, error) {
	if c.JWT == "" {
		return "", errors.New("natsx: no user jwt, enroll first")
	}
	return c.JWT, nil
}

// Sign implements Credentials.
func (c *SealedCredentials) Sign(nonce []byte) ([]byte, error) {
	seed, err := c.Sealer.Open(c.SealedNKeySeed, c.InstallID)
	if err != nil {
		return nil, errors.New("natsx: cannot open the sealed nkey seed")
	}
	defer clear(seed)
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return nil, errors.New("natsx: sealed nkey seed is invalid")
	}
	defer kp.Wipe()
	return kp.Sign(nonce)
}

// ClientCertificate implements Credentials.
func (c *SealedCredentials) ClientCertificate() (*tls.Certificate, error) {
	der, err := c.Sealer.Open(c.SealedTLSKey, c.InstallID)
	if err != nil {
		return nil, errors.New("natsx: cannot open the sealed tls key")
	}
	defer clear(der)
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, errors.New("natsx: sealed tls key is invalid")
	}
	cert := &tls.Certificate{PrivateKey: key}
	for rest := []byte(c.CertPEM); ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			cert.Certificate = append(cert.Certificate, blk.Bytes)
		}
	}
	if len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("natsx: no client certificate")
	}
	return cert, nil
}
