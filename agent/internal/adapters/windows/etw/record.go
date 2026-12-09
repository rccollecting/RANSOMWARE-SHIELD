//go:build windows

package etw

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Record is a decoded, self-contained copy of an EVENT_RECORD. UserData is
// copied because ETW reuses its buffer after the callback returns.
type Record struct {
	Provider windows.GUID
	ID       uint16
	Version  uint8
	Opcode   uint8
	Keyword  uint64
	PID      uint32
	TID      uint32
	Time     time.Time
	// Is64 reports whether pointer-sized fields in UserData are 8 bytes.
	Is64     bool
	UserData []byte
}

const filetimeToUnixEpoch100ns = 116444736000000000

func filetimeToTime(ft int64) time.Time {
	if ft <= filetimeToUnixEpoch100ns {
		return time.Time{}
	}
	return time.Unix(0, (ft-filetimeToUnixEpoch100ns)*100).UTC()
}

// recordFromRaw copies an EVENT_RECORD into a Record. The pointer must be
// valid for the duration of the call.
func recordFromRaw(r *eventRecord) Record {
	rec := Record{
		Provider: r.Header.ProviderID,
		ID:       r.Header.Descriptor.ID,
		Version:  r.Header.Descriptor.Version,
		Opcode:   r.Header.Descriptor.Opcode,
		Keyword:  r.Header.Descriptor.Keyword,
		PID:      r.Header.ProcessID,
		TID:      r.Header.ThreadID,
		Time:     filetimeToTime(r.Header.TimeStamp),
		Is64:     r.Header.Flags&headerFlag64Bit != 0,
	}
	if n := int(r.UserDataLength); n > 0 && r.UserData != nil {
		rec.UserData = make([]byte, n)
		copy(rec.UserData, unsafe.Slice((*byte)(r.UserData), n))
	}
	return rec
}
