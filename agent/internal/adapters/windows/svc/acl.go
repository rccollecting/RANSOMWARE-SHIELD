//go:build windows

package svc

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// ACL de carpetas (design §4.7): DACL protegida (sin herencia del padre).
const (
	// DataDirSDDL: solo SYSTEM y Administrators, control total, heredable.
	DataDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	// BinDirSDDL: SYSTEM y Administrators control total; Users solo lectura
	// y ejecución (no pueden reemplazar binarios).
	BinDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
)

// SecureDir crea la carpeta (si falta) y le aplica la DACL protegida. Las
// ACE heredables se propagan a lo que ya exista adentro.
func SecureDir(path, sddl string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	dacl, err := daclFromSDDL(sddl)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("ACL de %s: %w", path, err)
	}
	return nil
}

func daclFromSDDL(sddl string) (*windows.ACL, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("SDDL %q: %w", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, err
	}
	return dacl, nil
}
