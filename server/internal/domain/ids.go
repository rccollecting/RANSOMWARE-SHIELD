package domain

import (
	"crypto/sha256"
	"encoding/hex"
)

// ValidUUID reports whether s is a canonical lowercase uuid
// (8-4-4-4-12 hex digits).
func ValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'):
		default:
			return false
		}
	}
	return true
}

// EventRowID derives the primary key of a stored agent event from the
// credential-attributed tenant and agent plus the event id the agent chose.
// It is stable, so a redelivery hits the same key and the insert is
// idempotent, and it is scoped, so an agent can never collide with (or
// pre-claim) a key of another tenant. The result is a version 5 style uuid.
func EventRowID(tenant, agent, eventID string) string {
	h := sha256.New()
	for _, f := range []string{tenant, agent, eventID} {
		h.Write([]byte(f))
		h.Write([]byte{0})
	}
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}
