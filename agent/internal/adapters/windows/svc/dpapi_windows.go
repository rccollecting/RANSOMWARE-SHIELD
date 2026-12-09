//go:build windows

package svc

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DPAPISealer implements ports.SecretSealer with DPAPI at machine scope
// (CRYPTPROTECT_LOCAL_MACHINE): the service runs as LocalSystem and the blob
// must survive reboots and user changes, but it cannot be opened on another
// host. Machine scope is open to any local process unless entropy is added,
// so the install id is passed as entropy: it narrows who can open the blob but
// is not a secret against a local administrator (stated limit, design 9.4).
type DPAPISealer struct{}

const dpapiFlags = windows.CRYPTPROTECT_LOCAL_MACHINE | windows.CRYPTPROTECT_UI_FORBIDDEN

// Seal encrypts plain with DPAPI machine scope.
func (DPAPISealer) Seal(plain, entropy []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("dpapi: nothing to seal")
	}
	in, ent := blob(plain), entropyBlob(entropy)
	var out windows.DataBlob
	if err := windows.CryptProtectData(in, nil, ent, 0, nil, dpapiFlags, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

// Open decrypts a blob produced by Seal with the same entropy.
func (DPAPISealer) Open(sealed, entropy []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, errors.New("dpapi: empty blob")
	}
	in, ent := blob(sealed), entropyBlob(entropy)
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(in, nil, ent, 0, nil, dpapiFlags, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

func blob(b []byte) *windows.DataBlob {
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func entropyBlob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return nil
	}
	return blob(b)
}

// takeBlob copies a system-allocated blob into Go memory, wipes the original
// and frees it.
func takeBlob(d *windows.DataBlob) []byte {
	src := unsafe.Slice(d.Data, d.Size)
	out := append([]byte(nil), src...)
	clear(src)
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(d.Data)))
	return out
}
