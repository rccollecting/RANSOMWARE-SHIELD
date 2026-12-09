//go:build windows

// Package proc turns process starts into sabotage signals. The ETW
// Kernel-Process ProcessStart event carries no command line, so it is read
// from the new process with NtQueryInformationProcess and matched against
// data rules (app.CmdRuleSet).
package proc

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// processCommandLine is the ProcessCommandLine information class (Windows
// 8.1 and later). Unlike reading the PEB it needs only
// PROCESS_QUERY_LIMITED_INFORMATION, which the agent (SYSTEM) has for any
// normal process, and no ReadProcessMemory.
const processCommandLine = 60

// ReadCommandLine returns the command line of pid. It fails when the process
// already exited (short-lived tools can end before the ETW event is
// delivered; callers count those misses) or cannot be opened.
func ReadCommandLine(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	size := uint32(2048)
	for range 4 {
		buf := make([]uint64, (size+7)/8) // 8-byte aligned for the UNICODE_STRING header
		var ret uint32
		err := windows.NtQueryInformationProcess(h, processCommandLine, unsafe.Pointer(&buf[0]), size, &ret)
		if err == nil {
			us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
			if us.Length == 0 || us.Buffer == nil {
				return "", nil
			}
			return us.String(), nil
		}
		var st windows.NTStatus
		if errors.As(err, &st) && retryable(st) && ret > size {
			size = ret
			continue
		}
		return "", err
	}
	return "", errors.New("proc: command line kept growing while reading it")
}

func retryable(st windows.NTStatus) bool {
	return st == windows.STATUS_INFO_LENGTH_MISMATCH ||
		st == windows.STATUS_BUFFER_OVERFLOW ||
		st == windows.STATUS_BUFFER_TOO_SMALL
}
