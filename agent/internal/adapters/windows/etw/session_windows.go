//go:build windows

package etw

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modAdvapi32         = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW     = modAdvapi32.NewProc("StartTraceW")
	procControlTraceW   = modAdvapi32.NewProc("ControlTraceW")
	procEnableTraceEx2  = modAdvapi32.NewProc("EnableTraceEx2")
	procOpenTraceW      = modAdvapi32.NewProc("OpenTraceW")
	procProcessTrace    = modAdvapi32.NewProc("ProcessTrace")
	procCloseTrace      = modAdvapi32.NewProc("CloseTrace")
	invalidTraceHandle  = ^uint64(0)
	errSessionNotActive = errors.New("etw: la sesión no está activa")
)

// Constantes de evntrace.h / evntcons.h.
const (
	wnodeFlagTracedGUID         = 0x00020000
	eventTraceRealTimeMode      = 0x00000100
	eventTraceSystemLoggerMode  = 0x02000000
	eventTraceUseMsFlushTimer   = 0x00000010
	eventTraceControlQuery      = 0
	eventTraceControlStop       = 1
	eventControlCodeEnable      = 1
	processTraceModeRealTime    = 0x00000100
	processTraceModeEventRecord = 0x10000000
	eventFilterTypeEventID      = 0x80000200
	enableTraceParamsVersion2   = 2

	// EnableFlags del system logger (evntrace.h).
	KernelFlagProcess = 0x00000001

	headerFlag32Bit   = 0x0020
	headerFlag64Bit   = 0x0040
	headerFlagClassic = 0x0100

	errAlreadyExists  = syscall.Errno(183)
	errWMIInstanceNF  = syscall.Errno(4201) // ERROR_WMI_INSTANCE_NOT_FOUND
	errMoreData       = syscall.Errno(234)
	errInsufficientBf = syscall.Errno(122)
)

// wnodeHeader es WNODE_HEADER (48 bytes en 64 bits).
type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

// eventTraceProperties es EVENT_TRACE_PROPERTIES (120 bytes en 64 bits).
type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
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

// eventDescriptor es EVENT_DESCRIPTOR.
type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

// eventHeader es EVENT_HEADER (80 bytes).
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

// eventRecord es EVENT_RECORD (112 bytes).
type eventRecord struct {
	Header            eventHeader
	BufferContext     uint32
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          unsafe.Pointer
	UserContext       uintptr
}

// eventTraceHeader es EVENT_TRACE_HEADER (48 bytes).
type eventTraceHeader struct {
	Size          uint16
	FieldType     uint16
	Version       uint32
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	GUID          windows.GUID
	ProcessorTime uint64
}

// eventTrace es EVENT_TRACE (88 bytes).
type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       windows.GUID
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

// traceLogfileHeader es TRACE_LOGFILE_HEADER (280 bytes en 64 bits).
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
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           windows.Timezoneinformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

// eventTraceLogfile es EVENT_TRACE_LOGFILEW (448 bytes en 64 bits).
type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

// eventFilterDescriptor es EVENT_FILTER_DESCRIPTOR.
type eventFilterDescriptor struct {
	Ptr  uint64
	Size uint32
	Type uint32
}

// enableTraceParameters es ENABLE_TRACE_PARAMETERS (versión 2).
type enableTraceParameters struct {
	Version          uint32
	EnableProperty   uint32
	ControlFlags     uint32
	SourceID         windows.GUID
	EnableFilterDesc *eventFilterDescriptor
	FilterDescCount  uint32
}

// ProviderSpec habilita un proveedor manifestado en la sesión.
type ProviderSpec struct {
	GUID     windows.GUID
	Level    uint8
	MatchAny uint64
	MatchAll uint64
	// EventIDs, si no está vacío, filtra en el kernel: solo llegan esos IDs.
	EventIDs []uint16
}

// SessionConfig configura una sesión en tiempo real.
type SessionConfig struct {
	Name      string
	Providers []ProviderSpec
	// KernelFlags > 0 crea la sesión como "system logger" (Windows 8+) y
	// habilita esos EnableFlags del kernel (por ejemplo KernelFlagProcess).
	KernelFlags  uint32
	BufferSizeKB uint32
	MinBuffers   uint32
	MaxBuffers   uint32
	FlushSeconds uint32
	// FlushMillis (si > 0) reemplaza FlushSeconds con un timer en
	// milisegundos (EVENT_TRACE_USE_MS_FLUSH_TIMER, Windows 8+).
	FlushMillis uint32
}

// Record es la vista de un evento durante el callback. NO se puede
// retener: los bytes apuntan al buffer de ETW.
type Record struct {
	r *eventRecord
}

// Provider devuelve el GUID del proveedor (o de la clase MOF).
func (r Record) Provider() windows.GUID { return r.r.Header.ProviderID }

// ID del evento (0 en eventos MOF clásicos).
func (r Record) ID() uint16 { return r.r.Header.Descriptor.ID }

// Version del evento.
func (r Record) Version() uint8 { return r.r.Header.Descriptor.Version }

// Opcode del evento.
func (r Record) Opcode() uint8 { return r.r.Header.Descriptor.Opcode }

// PID del proceso en cuyo contexto se escribió el evento.
func (r Record) PID() uint32 { return r.r.Header.ProcessID }

// TID del hilo.
func (r Record) TID() uint32 { return r.r.Header.ThreadID }

// Classic informa si es un evento MOF (system logger).
func (r Record) Classic() bool { return r.r.Header.Flags&headerFlagClassic != 0 }

// Time convierte el timestamp (FILETIME, porque no pedimos RAW_TIMESTAMP).
func (r Record) Time() time.Time {
	ft := windows.Filetime{
		LowDateTime:  uint32(r.r.Header.TimeStamp),
		HighDateTime: uint32(r.r.Header.TimeStamp >> 32),
	}
	return time.Unix(0, ft.Nanoseconds())
}

// PointerSize del proceso que escribió el evento.
func (r Record) PointerSize() int {
	if r.r.Header.Flags&headerFlag32Bit != 0 {
		return 4
	}
	return 8
}

// Data devuelve UserData sin copiar. Válido solo dentro del callback.
func (r Record) Data() []byte {
	if r.r.UserData == nil || r.r.UserDataLength == 0 {
		return nil
	}
	return unsafe.Slice((*byte)(r.r.UserData), int(r.r.UserDataLength))
}

// Handler recibe cada evento en el hilo de ProcessTrace. Tiene que ser
// rápido y no puede retener Record.
type Handler func(Record)

// Registro global de callbacks: syscall.NewCallback tiene cupo limitado,
// así que hay uno solo y despacha por UserContext.
var (
	cbOnce   sync.Once
	cbPtr    uintptr
	handlers atomic.Pointer[map[uintptr]Handler]
	regMu    sync.Mutex
	nextCtx  uintptr = 1
)

func eventRecordCallback(r *eventRecord) uintptr {
	if m := handlers.Load(); m != nil {
		if h := (*m)[r.UserContext]; h != nil {
			h(Record{r: r})
		}
	}
	return 0
}

func registerHandler(h Handler) uintptr {
	cbOnce.Do(func() { cbPtr = syscall.NewCallback(eventRecordCallback) })
	regMu.Lock()
	defer regMu.Unlock()
	id := nextCtx
	nextCtx++
	nm := map[uintptr]Handler{}
	if m := handlers.Load(); m != nil {
		for k, v := range *m {
			nm[k] = v
		}
	}
	nm[id] = h
	handlers.Store(&nm)
	return id
}

func unregisterHandler(id uintptr) {
	regMu.Lock()
	defer regMu.Unlock()
	nm := map[uintptr]Handler{}
	if m := handlers.Load(); m != nil {
		for k, v := range *m {
			if k != id {
				nm[k] = v
			}
		}
	}
	handlers.Store(&nm)
}

// Session es una sesión ETW en tiempo real con un consumidor.
type Session struct {
	cfg     SessionConfig
	control uint64
	trace   uint64
	ctxID   uintptr
	done    chan struct{}
	err     error
	mu      sync.Mutex
	stopped bool
}

// newProps arma EVENT_TRACE_PROPERTIES + nombre en un solo buffer.
func newProps(name string, cfg *SessionConfig) (*eventTraceProperties, []byte, error) {
	n, err := windows.UTF16FromString(name)
	if err != nil {
		return nil, nil, err
	}
	size := int(unsafe.Sizeof(eventTraceProperties{})) + len(n)*2 + 2048 // holgura para el nombre del log
	buf := make([]byte, size)
	p := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	p.Wnode.BufferSize = uint32(size)
	p.Wnode.Flags = wnodeFlagTracedGUID
	p.Wnode.ClientContext = 1 // QPC
	p.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	if cfg != nil {
		p.BufferSize = cfg.BufferSizeKB
		p.MinimumBuffers = cfg.MinBuffers
		p.MaximumBuffers = cfg.MaxBuffers
		p.FlushTimer = cfg.FlushSeconds
		p.LogFileMode = eventTraceRealTimeMode
		if cfg.FlushMillis > 0 {
			p.FlushTimer = cfg.FlushMillis
			p.LogFileMode |= eventTraceUseMsFlushTimer
		}
		if cfg.KernelFlags != 0 {
			p.LogFileMode |= eventTraceSystemLoggerMode
			p.EnableFlags = cfg.KernelFlags
		}
	}
	return p, buf, nil
}

// StopSession detiene una sesión por nombre (por ejemplo, una vieja de una
// corrida anterior). No falla si no existe.
func StopSession(name string) error {
	p, buf, err := newProps(name, nil)
	if err != nil {
		return err
	}
	np, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(p)), eventTraceControlStop)
	runtime.KeepAlive(buf)
	if r != 0 && syscall.Errno(r) != errWMIInstanceNF {
		return fmt.Errorf("ControlTrace(stop %s): %w", name, syscall.Errno(r))
	}
	return nil
}

// SessionStats es lo que informa ControlTrace(QUERY).
type SessionStats struct {
	EventsLost          uint32
	RealTimeBuffersLost uint32
	BuffersWritten      uint32
}

// QuerySession consulta una sesión por nombre; error si no existe.
func QuerySession(name string) (SessionStats, error) {
	p, buf, err := newProps(name, nil)
	if err != nil {
		return SessionStats{}, err
	}
	np, _ := windows.UTF16PtrFromString(name)
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(p)), eventTraceControlQuery)
	runtime.KeepAlive(buf)
	if r != 0 {
		return SessionStats{}, fmt.Errorf("ControlTrace(query %s): %w", name, syscall.Errno(r))
	}
	return SessionStats{EventsLost: p.EventsLost, RealTimeBuffersLost: p.RealTimeBuffersLost, BuffersWritten: p.BuffersWritten}, nil
}

// StartSession crea la sesión (parando una vieja con el mismo nombre),
// habilita los proveedores y arranca el consumidor en una goroutine.
func StartSession(cfg SessionConfig, h Handler) (*Session, error) {
	if cfg.BufferSizeKB == 0 {
		cfg.BufferSizeKB = 64
	}
	if cfg.MinBuffers == 0 {
		cfg.MinBuffers = 8
	}
	if cfg.MaxBuffers == 0 {
		cfg.MaxBuffers = 64
	}
	if cfg.FlushSeconds == 0 {
		cfg.FlushSeconds = 1
	}
	np, err := windows.UTF16PtrFromString(cfg.Name)
	if err != nil {
		return nil, err
	}
	start := func() (uint64, error) {
		p, buf, err := newProps(cfg.Name, &cfg)
		if err != nil {
			return 0, err
		}
		var h uint64
		r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(np)), uintptr(unsafe.Pointer(p)))
		runtime.KeepAlive(buf)
		if r != 0 {
			return 0, syscall.Errno(r)
		}
		return h, nil
	}
	control, err := start()
	if errors.Is(err, errAlreadyExists) {
		// Hay una sesión vieja (crash anterior o un atacante que la ocupó):
		// la paramos y recreamos.
		_ = StopSession(cfg.Name)
		control, err = start()
	}
	if err != nil {
		return nil, fmt.Errorf("StartTrace(%s): %w", cfg.Name, err)
	}
	s := &Session{cfg: cfg, control: control, done: make(chan struct{})}
	for _, pv := range cfg.Providers {
		if err := enableProvider(control, pv); err != nil {
			_ = StopSession(cfg.Name)
			return nil, err
		}
	}
	s.ctxID = registerHandler(h)
	lf := eventTraceLogfile{
		LoggerName:          np,
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecord,
		EventRecordCallback: cbPtr,
		Context:             s.ctxID,
	}
	r, _, e := procOpenTraceW.Call(uintptr(unsafe.Pointer(&lf)))
	if uint64(r) == invalidTraceHandle {
		unregisterHandler(s.ctxID)
		_ = StopSession(cfg.Name)
		return nil, fmt.Errorf("OpenTrace(%s): %w", cfg.Name, e)
	}
	s.trace = uint64(r)
	go s.process()
	return s, nil
}

func enableProvider(control uint64, pv ProviderSpec) error {
	var params *enableTraceParameters
	var filterBuf []byte
	var desc eventFilterDescriptor
	if len(pv.EventIDs) > 0 {
		// EVENT_FILTER_EVENT_ID: FilterIn, Reserved, Count, Events[].
		filterBuf = make([]byte, 4+2*len(pv.EventIDs))
		filterBuf[0] = 1
		filterBuf[2] = byte(len(pv.EventIDs))
		filterBuf[3] = byte(len(pv.EventIDs) >> 8)
		for i, id := range pv.EventIDs {
			filterBuf[4+2*i] = byte(id)
			filterBuf[5+2*i] = byte(id >> 8)
		}
		desc = eventFilterDescriptor{Ptr: uint64(uintptr(unsafe.Pointer(&filterBuf[0]))), Size: uint32(len(filterBuf)), Type: eventFilterTypeEventID}
		params = &enableTraceParameters{Version: enableTraceParamsVersion2, EnableFilterDesc: &desc, FilterDescCount: 1}
	}
	guid := pv.GUID
	r, _, _ := procEnableTraceEx2.Call(
		uintptr(control),
		uintptr(unsafe.Pointer(&guid)),
		eventControlCodeEnable,
		uintptr(pv.Level),
		uintptr(pv.MatchAny),
		uintptr(pv.MatchAll),
		0,
		uintptr(unsafe.Pointer(params)),
	)
	runtime.KeepAlive(filterBuf)
	if r != 0 {
		return fmt.Errorf("EnableTraceEx2(%s): %w", pv.GUID.String(), syscall.Errno(r))
	}
	return nil
}

func (s *Session) process() {
	defer close(s.done)
	h := s.trace
	r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
	_, _, _ = procCloseTrace.Call(uintptr(h))
	unregisterHandler(s.ctxID)
	if r != 0 && syscall.Errno(r) != windows.ERROR_CANCELLED {
		s.err = fmt.Errorf("ProcessTrace(%s): %w", s.cfg.Name, syscall.Errno(r))
	} else {
		s.err = errSessionNotActive
	}
}

// Done se cierra cuando ProcessTrace termina (sesión parada o muerta).
func (s *Session) Done() <-chan struct{} { return s.done }

// Err informa por qué terminó el consumidor (válido después de Done).
func (s *Session) Err() error { return s.err }

// Stop detiene la sesión y espera al consumidor.
func (s *Session) Stop() error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		<-s.done
		return nil
	}
	s.stopped = true
	s.mu.Unlock()
	err := StopSession(s.cfg.Name)
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		// ProcessTrace no volvió: forzamos el cierre del handle de consumo.
		_, _, _ = procCloseTrace.Call(uintptr(s.trace))
		<-s.done
	}
	return err
}
