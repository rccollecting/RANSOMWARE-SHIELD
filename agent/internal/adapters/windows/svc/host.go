//go:build windows

package svc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

// Host devuelve nombre, versión de Windows y MachineGuid.
func Host() ports.HostInfo {
	hn, _ := os.Hostname()
	v := windows.RtlGetVersion()
	osv := fmt.Sprintf("Windows %d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		if pn, _, err := k.GetStringValue("ProductName"); err == nil && pn != "" {
			osv = fmt.Sprintf("%s (%d.%d.%d)", pn, v.MajorVersion, v.MinorVersion, v.BuildNumber)
		}
		_ = k.Close()
	}
	var mid string
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`,
		registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		mid, _, _ = k.GetStringValue("MachineGuid")
		_ = k.Close()
	}
	return ports.HostInfo{Hostname: hn, OSVersion: osv, MachineID: strings.ToLower(mid)}
}

// IsElevated informa si el proceso corre como administrador elevado.
func IsElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// CopyFile copia src a dst (reemplaza dst).
func CopyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// SamePath compara rutas Windows sin distinguir mayúsculas.
func SamePath(a, b string) bool {
	aa, err1 := filepath.Abs(a)
	bb, err2 := filepath.Abs(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(a, b)
	}
	return strings.EqualFold(filepath.Clean(aa), filepath.Clean(bb))
}

// RemoveOrSchedule borra path; si está en uso (el ejecutable que corre la
// desinstalación) lo programa para borrarse al reiniciar.
func RemoveOrSchedule(path string) (scheduled bool, err error) {
	err = os.Remove(path)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	p, perr := windows.UTF16PtrFromString(path)
	if perr != nil {
		return false, err
	}
	if merr := windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT); merr != nil {
		return false, fmt.Errorf("%v (y no se pudo programar el borrado: %v)", err, merr)
	}
	return true, nil
}
