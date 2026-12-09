package app

import (
	"crypto/x509"
	"time"
)

// ParsePins parses a SERVER_CA_PIN list for the other TLS clients of the
// agent (the NATS channel pins the same keys as enrollment).
func ParsePins(list string) ([][]byte, error) { return parsePin(list) }

// VerifyPinnedChain verifies a presented server chain for host against the
// pinned certificates, exactly like enrollment does.
func VerifyPinnedChain(chain []*x509.Certificate, host string, pins [][]byte, now time.Time) error {
	return verifyPinned(chain, host, pins, now)
}
