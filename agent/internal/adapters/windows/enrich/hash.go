package enrich

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// MaxHashSize is the largest file hashed (100 MB, design 4.4).
const MaxHashSize = 100 << 20

// ErrTooLarge marks an image skipped by the hash size cap.
var ErrTooLarge = errors.New("enrich: image too large to hash")

// SHA256File returns the lowercase hex SHA-256 of path, or ErrTooLarge when
// the file is larger than max, so huge images never stall enrichment.
func SHA256File(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if st.Size() > max {
		return "", ErrTooLarge
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
