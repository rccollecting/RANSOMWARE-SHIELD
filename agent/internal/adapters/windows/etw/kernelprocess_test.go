//go:build windows

package etw

import "testing"

func procRec(id uint16, ver uint8, pid uint32, data []byte) Record {
	return Record{Provider: KernelProcessGUID, ID: id, Version: ver, PID: pid, Time: t0, Is64: true, UserData: data}
}

func startData(pid uint32, createFT uint64, ppid, session, flags uint32, image string) []byte {
	return new(fixture).u32(pid).u64(createFT).u32(ppid).u32(session).u32(flags).wstr(image).u32(0).u32(0).Bytes()
}

func TestKernelProcessGUIDIsTheVerifiedOne(t *testing.T) {
	// Verified on this machine with: wevtutil gp Microsoft-Windows-Kernel-Process
	if got := KernelProcessGUID.String(); got != "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}" {
		t.Fatalf("guid = %s", got)
	}
	if got := KernelFileGUID.String(); got != "{EDD08927-9CC4-4E65-B970-C2560FB5C289}" {
		t.Fatalf("guid = %s", got)
	}
}

func TestParseProcessStartV4(t *testing.T) {
	// The new process id is in the payload; the header PID is the creator.
	ev, ok := ParseProcess(procRec(1, 4, 700, startData(1234, 133500000000000000, 700, 1, 0, "powershell.exe")))
	if !ok {
		t.Fatal("not parsed")
	}
	if ev.Kind != ProcessStarted || ev.PID != 1234 || ev.ParentPID != 700 || ev.Image != "powershell.exe" || ev.SessionID != 1 {
		t.Fatalf("event = %+v", ev)
	}
	if !ev.At.Equal(t0) {
		t.Fatalf("at = %v", ev.At)
	}
}

func TestParseProcessStartLegacyVersionsUseAnsiImage(t *testing.T) {
	data := new(fixture).u32(55).u64(1).u32(4).u32(0).astr("cmd.exe").Bytes()
	ev, ok := ParseProcess(procRec(1, 0, 4, data))
	if !ok || ev.PID != 55 || ev.ParentPID != 4 || ev.Image != "cmd.exe" {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

func TestParseProcessStop(t *testing.T) {
	data := new(fixture).u32(1234).u64(1).u64(2).u32(0).Bytes()
	ev, ok := ParseProcess(procRec(2, 3, 1234, data))
	if !ok || ev.Kind != ProcessStopped || ev.PID != 1234 {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

func TestParseProcessIgnoresOtherEventsAndProviders(t *testing.T) {
	if _, ok := ParseProcess(procRec(5, 0, 1, []byte{1, 2, 3, 4})); ok { // ImageLoad
		t.Error("ImageLoad must be ignored")
	}
	r := procRec(1, 4, 1, startData(1, 1, 1, 1, 0, "a.exe"))
	r.Provider = KernelFileGUID
	if _, ok := ParseProcess(r); ok {
		t.Error("foreign provider parsed")
	}
}

func TestParseProcessSurvivesTruncatedData(t *testing.T) {
	full := startData(1234, 1, 700, 1, 0, "powershell.exe")
	for n := 0; n < len(full); n++ {
		ParseProcess(procRec(1, 4, 1, full[:n])) // must not panic
	}
}
