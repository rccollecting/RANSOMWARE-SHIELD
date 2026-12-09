// Package transport es el canal HTTPS del agente (ADR 0001: HTTPS + mTLS en
// lugar de NATS). Enrolamiento contra <server-url>/api/v1/agent/enroll sin
// certificado de cliente; el resto contra agents_url/v1/agent/* con el
// certificado emitido al enrolar. Solo stdlib.
package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// PinPrefix es el prefijo del formato de --ca-pin.
const PinPrefix = "sha256:"

// ParsePin valida `sha256:<hex de 64>` y devuelve los 32 bytes.
func ParsePin(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if !strings.HasPrefix(strings.ToLower(s), PinPrefix) {
		return nil, fmt.Errorf("pin %q: el formato es sha256:<hex del SPKI>", s)
	}
	raw, err := hex.DecodeString(strings.ToLower(s[len(PinPrefix):]))
	if err != nil || len(raw) != sha256.Size {
		return nil, fmt.Errorf("pin %q: hacen falta 64 dígitos hexadecimales", s)
	}
	return raw, nil
}

// SPKIPin devuelve el pin de un certificado: sha256:<hex> de su SPKI.
func SPKIPin(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return PinPrefix + hex.EncodeToString(sum[:])
}

func matchPin(c *x509.Certificate, pin []byte) bool {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return len(pin) == sha256.Size && string(sum[:]) == string(pin)
}

// TrustOptions dice cómo verificar al servidor.
type TrustOptions struct {
	// ServerCAPEM se suma a las raíces del sistema (piloto autofirmado).
	ServerCAPEM []byte
	// CAPin (opcional) exige que algún certificado de la cadena validada
	// tenga ese SPKI. Si la cadena no verifica contra las raíces, un
	// certificado presentado por el servidor cuyo SPKI coincide con el pin
	// funciona como raíz (piloto autofirmado sin archivo de CA).
	CAPin string
}

// rootPool arma raíces del sistema + CA opcional.
func rootPool(caPEM []byte) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if len(caPEM) > 0 && !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("el archivo de CA del servidor no tiene certificados PEM válidos")
	}
	return pool, nil
}

// clientTLS arma la configuración TLS del cliente para hablar con host (el
// nombre o IP de la URL: se verifica contra el certificado).
func clientTLS(host string, t TrustOptions, getCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) (*tls.Config, error) {
	roots, err := rootPool(t.ServerCAPEM)
	if err != nil {
		return nil, err
	}
	pin, err := ParsePin(t.CAPin)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:           tls.VersionTLS12,
		RootCAs:              roots,
		GetClientCertificate: getCert,
	}
	if len(pin) > 0 {
		// Con pin, la verificación la hace verifyWithPin completa (cadena,
		// nombre y pin). No hay atajo: si no verifica, el handshake falla.
		cfg.InsecureSkipVerify = true // #nosec G402 -- la verificación completa la hace VerifyConnection
		// El nombre se toma de la URL, no de cs.ServerName: con una IP no
		// viaja SNI y quedaría vacío (sin chequeo de nombre).
		cfg.VerifyConnection = func(cs tls.ConnectionState) error { return verifyWithPin(cs, host, roots, pin) }
	}
	return cfg, nil
}

func verifyWithPin(cs tls.ConnectionState, host string, roots *x509.CertPool, pin []byte) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("el servidor no presentó certificado")
	}
	if host == "" {
		return errors.New("falta el nombre del servidor para verificar el certificado")
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter}
	chains, err := leaf.Verify(opts)
	if err != nil {
		pinned := x509.NewCertPool()
		found := false
		for _, c := range cs.PeerCertificates {
			if matchPin(c, pin) {
				pinned.AddCert(c)
				found = true
			}
		}
		if !found {
			return fmt.Errorf("la cadena del servidor no verifica y ningún certificado coincide con --ca-pin: %w", err)
		}
		opts.Roots = pinned
		if chains, err = leaf.Verify(opts); err != nil {
			return fmt.Errorf("el certificado del servidor no verifica contra el certificado fijado: %w", err)
		}
	}
	for _, ch := range chains {
		for _, c := range ch {
			if matchPin(c, pin) {
				return nil
			}
		}
	}
	return errors.New("ningún certificado de la cadena del servidor coincide con --ca-pin")
}

// certHolder guarda el certificado de cliente vigente (se cambia al renovar).
type certHolder struct {
	mu   sync.RWMutex
	cert *tls.Certificate
}

func (h *certHolder) set(c tls.Certificate) {
	h.mu.Lock()
	h.cert = &c
	h.mu.Unlock()
}

func (h *certHolder) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.cert == nil {
		// Sin certificado se manda una lista vacía: el servidor rechaza.
		return &tls.Certificate{}, nil
	}
	return h.cert, nil
}
