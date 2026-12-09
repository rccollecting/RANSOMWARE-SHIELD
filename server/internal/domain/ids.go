// Package domain contiene las reglas del plano de control que no dependen de
// I/O: roles y permisos, máquina de estados de incidentes, composición de la
// política, TOTP y cadena de auditoría. Solo importa stdlib y los tipos de
// contrato (contracts/gen/go), que también son solo stdlib.
package domain

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

// NewID devuelve un UUID v4 aleatorio en minúsculas.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("domain: sin entropía del sistema: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	var out [36]byte
	hex.Encode(out[0:8], b[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], b[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], b[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], b[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], b[10:16])
	return string(out[:])
}

// IsUUID informa si s tiene la forma canónica de un UUID (8-4-4-4-12 hex).
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}

// NormalizeID pasa un UUID a minúsculas (forma canónica en la base).
func NormalizeID(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
