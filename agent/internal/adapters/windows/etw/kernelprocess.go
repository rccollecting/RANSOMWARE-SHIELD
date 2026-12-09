//go:build windows

package etw

import (
	"time"

	"golang.org/x/sys/windows"
)

// KernelProcessGUID is Microsoft-Windows-Kernel-Process.
//
// Verified on this machine with wevtutil gp Microsoft-Windows-Kernel-Process
// /ge:true /gm:true: GUID {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}; keyword
// 0x10 WINEVENT_KEYWORD_PROCESS; task ids 1 ProcessStart, 2 ProcessStop,
// 3/4 ThreadStart/Stop, 5/6 ImageLoad/Unload, 15 ProcessRundown. ProcessStart
// exists in versions 0 to 4, ProcessStop in 0 to 3.
//
// Payload layout (public schema, NOT visible in the manifest dump; pinned by
// fixtures and to be confirmed by the integration job):
//
//	v3 and later: ProcessID u32, CreateTime u64, ParentProcessID u32,
//	              SessionID u32, Flags u32, ImageName (UTF-16z), ...
//	v0 to v2:     ProcessID u32, CreateTime u64, ParentProcessID u32,
//	              SessionID u32, ImageName (ANSI z)
//
// ImageName is the image file name, not the full path, and the command line
// is NOT part of the event: it is read later with NtQueryInformationProcess
// (design [NV], PR 1.25). The header PID of ProcessStart is the creator, so
// the new PID comes from the payload.
var KernelProcessGUID = windows.GUID{Data1: 0x22FB2CD6, Data2: 0x0E7B, Data3: 0x422B, Data4: [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}

// ProcessKeyword is WINEVENT_KEYWORD_PROCESS, the only keyword needed.
const ProcessKeyword uint64 = 0x10

const (
	procEvStart = 1
	procEvStop  = 2
)

// ProcessEventKind distinguishes start from stop.
type ProcessEventKind uint8

// Process event kinds.
const (
	ProcessStarted ProcessEventKind = iota + 1
	ProcessStopped
)

// ProcessEvent is a process start or stop.
type ProcessEvent struct {
	Kind      ProcessEventKind
	PID       uint32
	ParentPID uint32
	SessionID uint32
	Image     string // file name as reported by the provider
	At        time.Time
}

// ParseProcess decodes ProcessStart and ProcessStop records; others return false.
func ParseProcess(r Record) (ProcessEvent, bool) {
	if r.Provider != KernelProcessGUID {
		return ProcessEvent{}, false
	}
	rd := newReader(r)
	switch r.ID {
	case procEvStart:
		ev := ProcessEvent{Kind: ProcessStarted, At: r.Time}
		ev.PID = rd.u32()
		rd.u64() // CreateTime
		ev.ParentPID = rd.u32()
		ev.SessionID = rd.u32()
		if r.Version >= 3 {
			rd.u32() // Flags
			ev.Image = rd.wstring()
		} else {
			ev.Image = rd.astring()
		}
		if rd.bad {
			return ProcessEvent{}, false
		}
		return ev, true
	case procEvStop:
		pid := rd.u32()
		if rd.bad {
			return ProcessEvent{}, false
		}
		return ProcessEvent{Kind: ProcessStopped, PID: pid, At: r.Time}, true
	}
	return ProcessEvent{}, false
}
