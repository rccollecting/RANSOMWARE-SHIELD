// Package pki implementa la PKI de agentes (design §5.4): CA raíz de
// plataforma (fuera de línea), CA emisora online y certificados de cliente de
// agente con SAN URI urn:shield:tenant:<t>:agent:<a>.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// Vigencias.
const (
	AgentCertValidity   = 30 * 24 * time.Hour
	RootValidity        = 10 * 365 * 24 * time.Hour
	IssuingValidity     = 5 * 365 * 24 * time.Hour
	DevServerValidity   = 365 * 24 * time.Hour
	backdate            = 5 * time.Minute
	maxCSRBytes         = 16 * 1024
	organization        = "Ransomware Shield"
	agentCertCommonName = "shield-agent"
)

// Errores de verificación de certificados de agente.
var (
	ErrBadCSR       = errors.New("CSR inválido")
	ErrCSRKey       = errors.New("el CSR debe usar una clave ECDSA P-256")
	ErrCertChain    = errors.New("certificado no emitido por la CA de agentes")
	ErrCertSAN      = errors.New("certificado sin SAN URI de agente válido")
	ErrCertExpired  = errors.New("certificado vencido o todavía no válido")
	ErrCertMalform  = errors.New("certificado mal formado")
	ErrNoIssuingKey = errors.New("la PKI no está inicializada (corré `shieldd pki init`)")
)

// Bundle es la PKI recién generada por `pki init`.
type Bundle struct {
	RootCert    *x509.Certificate
	RootKey     *ecdsa.PrivateKey
	IssuingCert *x509.Certificate
	IssuingKey  *ecdsa.PrivateKey
}

// Generate crea la CA raíz (P-384, 10 años) y la CA emisora de agentes
// (P-256, 5 años, MaxPathLen 0) firmada por la raíz.
func Generate(now time.Time) (*Bundle, error) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{Organization: []string{organization}, CommonName: "Ransomware Shield Root CA"},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(RootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}
	issKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	issTmpl := &x509.Certificate{
		SerialNumber:          randomSerial(),
		Subject:               pkix.Name{Organization: []string{organization}, CommonName: "Ransomware Shield Agents Issuing CA"},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(IssuingValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	issDER, err := x509.CreateCertificate(rand.Reader, issTmpl, rootCert, &issKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	issCert, err := x509.ParseCertificate(issDER)
	if err != nil {
		return nil, err
	}
	return &Bundle{RootCert: rootCert, RootKey: rootKey, IssuingCert: issCert, IssuingKey: issKey}, nil
}

// IssueServerCert emite un certificado de servidor TLS firmado por la raíz
// (solo para `pki init --dev` y tests del modo direct-mtls).
func IssueServerCert(root *x509.Certificate, rootKey crypto.Signer, hosts []string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{Organization: []string{organization}, CommonName: "shieldd dev"},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(DevServerValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err = MarshalKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return CertPEM(der), keyPEM, nil
}

// CA es la CA emisora online. Implementa ports.CertAuthority.
type CA struct {
	root       *x509.Certificate
	issuing    *x509.Certificate
	key        crypto.Signer
	issuerPool *x509.CertPool
	chainPEM   []byte
}

var _ ports.CertAuthority = (*CA)(nil)

// NewCA arma la CA emisora a partir de los PEM y la clave ya descifrada.
func NewCA(rootPEM, issuingPEM []byte, issuingKey crypto.Signer) (*CA, error) {
	root, err := ParseCertPEM(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("CA raíz: %w", err)
	}
	iss, err := ParseCertPEM(issuingPEM)
	if err != nil {
		return nil, fmt.Errorf("CA emisora: %w", err)
	}
	if err := iss.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("la CA emisora no está firmada por la raíz: %w", err)
	}
	pub, ok := issuingKey.Public().(*ecdsa.PublicKey)
	ipub, ok2 := iss.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ok2 || !pub.Equal(ipub) {
		return nil, errors.New("la clave de la CA emisora no corresponde a su certificado")
	}
	pool := x509.NewCertPool()
	pool.AddCert(iss)
	chain := append(CertPEM(iss.Raw), CertPEM(root.Raw)...)
	return &CA{root: root, issuing: iss, key: issuingKey, issuerPool: pool, chainPEM: chain}, nil
}

// ChainPEM devuelve emisora + raíz en PEM.
func (c *CA) ChainPEM() []byte { return append([]byte(nil), c.chainPEM...) }

// IssuerPool es el pool con la CA emisora (para tls.Config.ClientCAs).
func (c *CA) IssuerPool() *x509.CertPool { return c.issuerPool }

// AgentURI arma el SAN URI de un agente.
func AgentURI(tenantID, agentID string) string {
	return shieldv1.AgentURIPrefix + tenantID + ":agent:" + agentID
}

// ParseAgentURI extrae tenant y agente del SAN URI.
func ParseAgentURI(s string) (tenantID, agentID string, ok bool) {
	if !strings.HasPrefix(s, shieldv1.AgentURIPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(s, shieldv1.AgentURIPrefix)
	t, a, found := strings.Cut(rest, ":agent:")
	if !found || !domain.IsUUID(t) || !domain.IsUUID(a) {
		return "", "", false
	}
	return strings.ToLower(t), strings.ToLower(a), true
}

// IssueAgentCert valida el CSR y emite el certificado de cliente.
func (c *CA) IssueAgentCert(csrPEM []byte, tenantID, agentID string, now time.Time) (ports.IssuedCert, error) {
	if c == nil || c.key == nil {
		return ports.IssuedCert{}, ErrNoIssuingKey
	}
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		return ports.IssuedCert{}, err
	}
	u, err := url.Parse(AgentURI(tenantID, agentID))
	if err != nil {
		return ports.IssuedCert{}, err
	}
	serial := randomSerial()
	notAfter := now.Add(AgentCertValidity)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{organization}, OrganizationalUnit: []string{tenantID}, CommonName: agentID},
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.issuing, csr.PublicKey, c.key)
	if err != nil {
		return ports.IssuedCert{}, err
	}
	return ports.IssuedCert{CertPEM: CertPEM(der), Serial: SerialHex(serial), NotAfter: notAfter}, nil
}

// ParseCSR decodifica y valida un CSR: firma correcta y clave ECDSA P-256.
func ParseCSR(csrPEM []byte) (*x509.CertificateRequest, error) {
	if len(csrPEM) == 0 || len(csrPEM) > maxCSRBytes {
		return nil, ErrBadCSR
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, ErrBadCSR
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, ErrBadCSR
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, ErrBadCSR
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrCSRKey
	}
	return csr, nil
}

// VerifyAgentCert verifica un certificado de cliente de agente (DER).
func (c *CA) VerifyAgentCert(der []byte, now time.Time) (ports.AgentIdentity, error) {
	var id ports.AgentIdentity
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return id, ErrCertMalform
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return id, ErrCertExpired
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       c.issuerPool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return id, ErrCertChain
	}
	if cert.IsCA || len(cert.URIs) != 1 {
		return id, ErrCertSAN
	}
	t, a, ok := ParseAgentURI(cert.URIs[0].String())
	if !ok {
		return id, ErrCertSAN
	}
	return ports.AgentIdentity{TenantID: t, AgentID: a, Serial: SerialHex(cert.SerialNumber), NotAfter: cert.NotAfter}, nil
}

// SerialHex devuelve el número de serie en hex minúsculas.
func SerialHex(n *big.Int) string { return strings.ToLower(hex.EncodeToString(n.Bytes())) }

func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic(err)
	}
	return n.Add(n, big.NewInt(1))
}

// CertPEM codifica un DER como PEM.
func CertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// ParseCertPEM decodifica el primer certificado de un PEM.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, ErrCertMalform
	}
	return x509.ParseCertificate(block.Bytes)
}

// MarshalKeyPEM codifica una clave privada como PKCS#8 PEM.
func MarshalKeyPEM(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKeyPEM decodifica una clave privada PKCS#8 PEM.
func ParseKeyPEM(b []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("clave privada PEM inválida")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("tipo de clave no soportado")
	}
	return s, nil
}
