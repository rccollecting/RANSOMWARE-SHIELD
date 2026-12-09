package fake

import (
	"bytes"
	"errors"
)

// ErrSealMismatch is returned by Sealer.Open for a blob it did not produce or
// for different entropy.
var ErrSealMismatch = errors.New("fake sealer: blob or entropy mismatch")

// Sealer is a reversible, deliberately weak SecretSealer for tests. It is NOT
// encryption: the blob is an obfuscated copy. It does enforce the entropy
// binding, so tests can assert that Open needs the same entropy.
type Sealer struct{}

var sealMagic = []byte("FAKESEAL1\x00")

// Seal wraps plain and entropy into an opaque blob.
func (Sealer) Seal(plain, entropy []byte) ([]byte, error) {
	if len(entropy) > 255 {
		return nil, errors.New("fake sealer: entropy too long")
	}
	out := append([]byte{}, sealMagic...)
	out = append(out, byte(len(entropy)))
	out = append(out, entropy...)
	for _, b := range plain {
		out = append(out, b^0x5a)
	}
	return out, nil
}

// Open reverses Seal when the entropy matches.
func (Sealer) Open(sealed, entropy []byte) ([]byte, error) {
	if !bytes.HasPrefix(sealed, sealMagic) || len(sealed) < len(sealMagic)+1 {
		return nil, ErrSealMismatch
	}
	rest := sealed[len(sealMagic):]
	n := int(rest[0])
	if len(rest) < 1+n || !bytes.Equal(rest[1:1+n], entropy) {
		return nil, ErrSealMismatch
	}
	body := rest[1+n:]
	plain := make([]byte, len(body))
	for i, b := range body {
		plain[i] = b ^ 0x5a
	}
	return plain, nil
}
