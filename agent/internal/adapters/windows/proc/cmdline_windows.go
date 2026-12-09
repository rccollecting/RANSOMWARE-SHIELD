//go:build windows

package proc

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ReadCommandLine lee la línea de comandos de un proceso con
// NtQueryInformationProcess(ProcessCommandLineInformation), que alcanza con
// PROCESS_QUERY_LIMITED_INFORMATION (Windows 8.1+). Falla si el proceso ya
// terminó: para los cortos está la línea de comandos del evento MOF.
func ReadCommandLine(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	size := uint32(4096)
	for i := 0; i < 4; i++ {
		buf := make([]byte, size)
		var ret uint32
		err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), size, &ret)
		if err == nil {
			us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
			if us.Buffer == nil || us.Length == 0 {
				return "", nil
			}
			// El texto queda dentro de buf, justo después del UNICODE_STRING.
			return utf16Slice(us), nil
		}
		if errors.Is(err, windows.STATUS_INFO_LENGTH_MISMATCH) && ret > size {
			size = ret
			continue
		}
		return "", err
	}
	return "", errors.New("línea de comandos demasiado larga")
}

// utf16Slice convierte el UNICODE_STRING respetando Length (no hay
// garantía de terminador).
func utf16Slice(us *windows.NTUnicodeString) string {
	n := int(us.Length / 2)
	s := unsafe.Slice(us.Buffer, n)
	return windows.UTF16ToString(s)
}
