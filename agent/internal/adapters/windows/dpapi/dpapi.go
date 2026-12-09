//go:build windows

// Package dpapi cifra secretos del agente (clave TLS P-256, secreto
// break-glass) con DPAPI de MÁQUINA (CryptProtectData con
// CRYPTPROTECT_LOCAL_MACHINE), design §4.7. Límite honesto: cualquier
// proceso SYSTEM del mismo equipo puede descifrar (TPM queda para después);
// la ACL de C:\ProgramData\RansomwareShield y el cert de 30 días acotan el daño.
package dpapi

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

// defaultEntropy liga los blobs a este producto (no es un secreto).
var defaultEntropy = []byte("RansomwareShield/agent/v1")

// Machine implementa ports.SecretProtector con DPAPI de máquina.
type Machine struct {
	// Entropy opcional; vacío = la del producto.
	Entropy []byte
}

var _ ports.SecretProtector = Machine{}

const flags = windows.CRYPTPROTECT_LOCAL_MACHINE | windows.CRYPTPROTECT_UI_FORBIDDEN

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func (m Machine) entropy() []byte {
	if len(m.Entropy) > 0 {
		return m.Entropy
	}
	return defaultEntropy
}

// Protect cifra plain.
func (m Machine) Protect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("nada para cifrar")
	}
	var out windows.DataBlob
	name, _ := windows.UTF16PtrFromString("RansomwareShield")
	if err := windows.CryptProtectData(blob(plain), name, blob(m.entropy()), 0, nil, flags, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

// Unprotect descifra un blob de Protect.
func (m Machine) Unprotect(enc []byte) ([]byte, error) {
	if len(enc) == 0 {
		return nil, errors.New("blob vacío")
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(enc), nil, blob(m.entropy()), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

// takeBlob copia el resultado a memoria de Go, borra el original y lo libera.
func takeBlob(b *windows.DataBlob) []byte {
	if b.Data == nil || b.Size == 0 {
		return nil
	}
	src := unsafe.Slice(b.Data, b.Size)
	out := make([]byte, b.Size)
	copy(out, src)
	for i := range src {
		src[i] = 0
	}
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(b.Data)))
	return out
}
