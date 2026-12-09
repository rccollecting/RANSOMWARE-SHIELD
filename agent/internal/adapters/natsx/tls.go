package natsx

import (
	"crypto/tls"
	"errors"
	"net/url"
	"time"

	"ransomware-shield/agent/internal/app"
)

// ErrInsecureURL is returned for any channel URL that is not wss.
var ErrInsecureURL = errors.New("natsx: only wss:// is allowed")

// Credentials is the identity of the agent on the channel. Implementations
// read sealed material only for the moment it is used.
type Credentials interface {
	// UserJWT is the NATS user JWT issued at enrollment.
	UserJWT() (string, error)
	// Sign signs the server nonce with the user nkey.
	Sign(nonce []byte) ([]byte, error)
	// ClientCertificate is the mTLS client certificate with its key.
	ClientCertificate() (*tls.Certificate, error)
}

// ValidateURL accepts only wss:// and returns the host to verify the server
// certificate against (taken from the URL, so an IP endpoint is checked too).
func ValidateURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "wss" {
		return "", ErrInsecureURL
	}
	if u.Hostname() == "" {
		return "", errors.New("natsx: channel url has no host")
	}
	return u.Hostname(), nil
}

// NewTLSConfig builds the client TLS configuration: server verification for
// host (against the pinned certificates when caPin is set, the system roots
// otherwise, never skipped) and the agent client certificate for mTLS.
func NewTLSConfig(host, caPin string, creds Credentials) (*tls.Config, error) {
	pins, err := app.ParsePins(caPin)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return creds.ClientCertificate()
		},
	}
	if len(pins) > 0 {
		cfg.InsecureSkipVerify = true //nolint:gosec // VerifyConnection replaces the default verification
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			// host comes from the URL: cs.ServerName is empty for IP endpoints.
			return app.VerifyPinnedChain(cs.PeerCertificates, host, pins, time.Now())
		}
	}
	return cfg, nil
}
