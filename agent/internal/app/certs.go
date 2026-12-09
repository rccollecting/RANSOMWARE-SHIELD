package app

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// NewKeyAndCSR genera una clave P-256 en el host (nunca sale) y su CSR.
func NewKeyAndCSR(commonName string) (*ecdsa.PrivateKey, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	if err != nil {
		return nil, "", err
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// AgentURI es el SAN URI esperado del certificado del agente.
func AgentURI(tenantID, agentID string) string {
	return shieldv1.AgentURIPrefix + tenantID + ":agent:" + agentID
}

// parseCerts lee todos los bloques CERTIFICATE de un PEM.
func parseCerts(pemData string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(pemData)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// ParseLeaf devuelve el primer certificado de un PEM (nil si no hay).
func ParseLeaf(certPEM string) *x509.Certificate {
	cs, err := parseCerts(certPEM)
	if err != nil || len(cs) == 0 {
		return nil
	}
	return cs[0]
}

// BuildClientCert arma el tls.Certificate de cliente (hoja + cadena) y
// verifica que la hoja corresponda a la clave.
func BuildClientCert(certPEM, chainPEM string, key crypto.Signer) (tls.Certificate, *x509.Certificate, error) {
	leafs, err := parseCerts(certPEM)
	if err != nil || len(leafs) == 0 {
		return tls.Certificate{}, nil, errors.New("certificado del agente ilegible")
	}
	leaf := leafs[0]
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	kp, ok2 := key.Public().(*ecdsa.PublicKey)
	if !ok || !ok2 || !pub.Equal(kp) {
		return tls.Certificate{}, nil, errors.New("el certificado no corresponde a la clave del agente")
	}
	chain := [][]byte{leaf.Raw}
	for _, c := range leafs[1:] {
		chain = append(chain, c.Raw)
	}
	if extra, err := parseCerts(chainPEM); err == nil {
		for _, c := range extra {
			chain = append(chain, c.Raw)
		}
	}
	return tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, leaf, nil
}

// CheckAgentCert exige el SAN URI urn:shield:tenant:<t>:agent:<a> y vigencia.
func CheckAgentCert(leaf *x509.Certificate, tenantID, agentID string, now time.Time) error {
	want := AgentURI(tenantID, agentID)
	found := false
	for _, u := range leaf.URIs {
		if u.String() == want {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("el certificado no tiene el SAN URI %s", want)
	}
	if now.After(leaf.NotAfter) {
		return fmt.Errorf("el certificado venció el %s", leaf.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// RenewDue devuelve cuándo renovar: a los 2/3 de la vida del certificado.
func RenewDue(leaf *x509.Certificate) time.Time {
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotBefore.Add(life * 2 / 3)
}

// loadKey descifra la clave privada guardada (PKCS#8 DER).
func loadKey(der []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("la clave del agente no es ECDSA P-256")
	}
	return ek, nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
