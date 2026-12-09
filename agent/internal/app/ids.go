package app

import (
	"crypto/rand"
	"encoding/hex"
)

// NewUUID devuelve un UUID v4 (crypto/rand). El servidor deduplica eventos
// por este id, así el outbox puede reintentar sin duplicar.
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand falló: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
