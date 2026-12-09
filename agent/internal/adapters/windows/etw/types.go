//go:build windows

// Package etw is a minimal Event Tracing for Windows consumer written without
// CGO on top of golang.org/x/sys/windows and syscall.NewCallback (ADR 02).
// The structure of the session lifecycle (StartTrace, EnableTraceEx2,
// OpenTrace, ProcessTrace) follows the ideas of bi-zone/etw (MIT); no code is
// copied and nothing GPL is involved.
package etw

import (
	"errors"
	"fmt"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Win32 constants (evntrace.h, evntcons.h).
const (
	wnodeFlagTracedGUID    = 0x00020000
	eventTraceRealTimeMode = 0x00000100
	controlTraceStop       = 1
	controlTraceQuery      = 0
	enableProviderCtl      = 1
	disableProviderCtl     = 0
	processTraceRealTime   = 0x00000100
	processTraceEventRec   = 0x10000000
	clientContextSysTime   = 2 // WNODE ClientContext: timestamps are FILETIME
	headerFlag64Bit        = 0x0040
	errorAlreadyExists     = 183
	errorWmiInstanceNotFnd = 4201
	invalidTraceHandle     = ^uint64(0)
	maxSessionNameChars    = 128
)

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32 // KB
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32 // seconds
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// properties is EVENT_TRACE_PROPERTIES followed by the logger name, the
// layout the API requires (name stored right after the struct).
type properties struct {
	props eventTraceProperties
	name  [maxSessionNameChars]uint16
}

type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size          uint16
	HeaderType    uint16
	Flags         uint16
	EventProperty uint16
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	ProviderID    windows.GUID
	Descriptor    eventDescriptor
	ProcessorTime uint64
	ActivityID    windows.GUID
}

type eventRecord struct {
	Header            eventHeader
	ProcessorNumber   uint8
	Alignment         uint8
	LoggerID          uint16
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      unsafe.Pointer
	UserData          unsafe.Pointer
	UserContext       uintptr
}

type eventTraceHeader struct {
	Size          uint16
	FieldTypeFlag uint16
	Class         uint32 // type, level, version packed
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	GUID          windows.GUID
	ClientContext uint32
	Flags         uint32
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    windows.GUID
	LoggerName         *uint16
	LogFileName        *uint16
	TimeZone           windows.Timezoneinformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfile struct {
	LogFileName   *uint16
	LoggerName    *uint16
	CurrentTime   int64
	BuffersRead   uint32
	Mode          uint32
	CurrentEvent  eventTrace
	LogfileHeader traceLogfileHeader
	BufferCb      uintptr
	BufferSize    uint32
	Filled        uint32
	EventsLost    uint32
	EventRecordCb uintptr
	IsKernelTrace uint32
	Context       uintptr
}

// Provider is one ETW provider to enable and its keyword filter.
type Provider struct {
	GUID     windows.GUID
	Level    uint8  // 0 means TRACE_LEVEL_INFORMATION (4)
	MatchAny uint64 // keyword mask; 0 would enable everything, so callers set it
}

// Config describes the real-time session.
type Config struct {
	Name         string
	Providers    []Provider
	BufferKB     uint32 // size of each buffer, default 64
	MinBuffers   uint32 // default 4
	MaxBuffers   uint32 // hard bound on memory, default 16 (1 MB)
	FlushSeconds uint32 // FlushTimer, default 1 (design: p95 <= 2 s)
}

func (c Config) withDefaults() Config {
	if c.BufferKB == 0 {
		c.BufferKB = 64
	}
	if c.MinBuffers == 0 {
		c.MinBuffers = 4
	}
	if c.MaxBuffers == 0 {
		c.MaxBuffers = 16
	}
	if c.MaxBuffers < c.MinBuffers {
		c.MaxBuffers = c.MinBuffers
	}
	if c.FlushSeconds == 0 {
		c.FlushSeconds = 1
	}
	return c
}

func (c Config) validate() error {
	if c.Name == "" {
		return errors.New("etw: empty session name")
	}
	if len(utf16.Encode([]rune(c.Name))) >= maxSessionNameChars {
		return fmt.Errorf("etw: session name longer than %d chars", maxSessionNameChars-1)
	}
	return nil
}

// newProperties builds the EVENT_TRACE_PROPERTIES block for a real-time
// session with bounded buffers and a 1 s flush timer.
func newProperties(c Config) *properties {
	p := &properties{}
	p.props.Wnode.BufferSize = uint32(unsafe.Sizeof(*p))
	p.props.Wnode.Flags = wnodeFlagTracedGUID
	p.props.Wnode.ClientContext = clientContextSysTime
	p.props.BufferSize = c.BufferKB
	p.props.MinimumBuffers = c.MinBuffers
	p.props.MaximumBuffers = c.MaxBuffers
	p.props.LogFileMode = eventTraceRealTimeMode
	p.props.FlushTimer = c.FlushSeconds
	p.props.LoggerNameOffset = uint32(unsafe.Sizeof(p.props))
	copy(p.name[:], utf16.Encode([]rune(c.Name)))
	return p
}
