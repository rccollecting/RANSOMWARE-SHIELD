//go:build windows

package etw

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32          = windows.NewLazySystemDLL("advapi32.dll")
	procStartTrace    = advapi32.NewProc("StartTraceW")
	procControlTrace  = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx = advapi32.NewProc("EnableTraceEx2")
	procOpenTrace     = advapi32.NewProc("OpenTraceW")
	procProcessTrace  = advapi32.NewProc("ProcessTrace")
	procCloseTrace    = advapi32.NewProc("CloseTrace")
)

// errno turns a Win32 status code (returned directly by the ETW APIs, not via
// GetLastError) into an error.
func errno(op string, code uintptr) error {
	if code == 0 {
		return nil
	}
	return fmt.Errorf("etw: %s: %w", op, syscall.Errno(code))
}

// Handler receives each record. It runs on the ProcessTrace thread, so it MUST
// be fast and non-blocking (push to a bounded channel and drop on overflow).
type Handler func(Record)

// registry maps the logfile Context to the owning session. One process-wide
// callback is created because syscall.NewCallback slots are never released.
var (
	registryMu   sync.Mutex
	registry     = map[uintptr]*Session{}
	nextContext  uintptr
	callbackOnce sync.Once
	callbackPtr  uintptr
)

func eventRecordCallback(r *eventRecord) uintptr {
	registryMu.Lock()
	s := registry[r.UserContext]
	registryMu.Unlock()
	if s != nil {
		s.handler(recordFromRaw(r))
	}
	return 0
}

// Session is a running real-time ETW session plus its consumer.
type Session struct {
	cfg     Config
	handler Handler
	session uint64 // controller handle from StartTrace
	trace   uint64 // consumer handle from OpenTrace
	context uintptr

	done    chan struct{}
	errMu   sync.Mutex
	err     error
	stopped sync.Once
}

// Start creates the session, enables the providers and starts consuming in a
// goroutine. A leftover session with the same name (orphan from a crashed
// agent) is stopped first.
func Start(cfg Config, h Handler) (*Session, error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if h == nil {
		return nil, errors.New("etw: nil handler")
	}
	s := &Session{cfg: cfg, handler: h, done: make(chan struct{})}

	handle, err := startTrace(cfg)
	if err != nil {
		return nil, err
	}
	s.session = handle

	for _, p := range cfg.Providers {
		if err := enableProvider(handle, p); err != nil {
			_ = s.control(controlTraceStop)
			return nil, err
		}
	}
	if err := s.open(); err != nil {
		_ = s.control(controlTraceStop)
		return nil, err
	}
	go s.consume()
	return s, nil
}

// StopByName stops a session by name. It is the orphan cleanup used before
// Start; a missing session is not an error.
func StopByName(name string) error {
	cfg := Config{Name: name}.withDefaults()
	if err := cfg.validate(); err != nil {
		return err
	}
	p := newProperties(cfg)
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r, _, _ := procControlTrace.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&p.props)), controlTraceStop)
	if r == 0 || r == errorWmiInstanceNotFnd {
		return nil
	}
	return errno("ControlTrace(stop by name)", r)
}

func startTrace(cfg Config) (uint64, error) {
	namePtr, err := windows.UTF16PtrFromString(cfg.Name)
	if err != nil {
		return 0, err
	}
	for attempt := 0; ; attempt++ {
		p := newProperties(cfg)
		var h uint64
		r, _, _ := procStartTrace.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&p.props)))
		if r == errorAlreadyExists && attempt == 0 {
			if err := StopByName(cfg.Name); err != nil {
				return 0, err
			}
			continue
		}
		if err := errno("StartTrace", r); err != nil {
			return 0, err
		}
		return h, nil
	}
}

// enableParameters is ENABLE_TRACE_PARAMETERS without filters.
type enableParameters struct {
	Version          uint32
	EnableProperty   uint32
	ControlFlags     uint32
	SourceID         windows.GUID
	EnableFilterDesc uintptr
	FilterDescCount  uint32
}

func enableProvider(session uint64, p Provider) error {
	level := p.Level
	if level == 0 {
		level = 4 // TRACE_LEVEL_INFORMATION
	}
	params := enableParameters{Version: 2} // ENABLE_TRACE_PARAMETERS_VERSION_2
	r, _, _ := procEnableTraceEx.Call(
		uintptr(session),
		uintptr(unsafe.Pointer(&p.GUID)),
		enableProviderCtl,
		uintptr(level),
		uintptr(p.MatchAny),
		0, 0,
		uintptr(unsafe.Pointer(&params)),
	)
	return errno("EnableTraceEx2", r)
}

func (s *Session) open() error {
	callbackOnce.Do(func() { callbackPtr = syscall.NewCallback(eventRecordCallback) })
	registryMu.Lock()
	nextContext++
	s.context = nextContext
	registry[s.context] = s
	registryMu.Unlock()

	namePtr, err := windows.UTF16PtrFromString(s.cfg.Name)
	if err != nil {
		return err
	}
	lf := &eventTraceLogfile{
		LoggerName:    namePtr,
		Mode:          processTraceRealTime | processTraceEventRec,
		EventRecordCb: callbackPtr,
		Context:       s.context,
	}
	r, _, e := procOpenTrace.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(r) == invalidTraceHandle {
		s.unregister()
		return fmt.Errorf("etw: OpenTrace: %w", e)
	}
	s.trace = uint64(r)
	return nil
}

func (s *Session) unregister() {
	registryMu.Lock()
	delete(registry, s.context)
	registryMu.Unlock()
}

// consume blocks in ProcessTrace until the session is stopped (by Stop or by
// someone else), then publishes the reason and closes Done.
func (s *Session) consume() {
	defer close(s.done)
	h := s.trace
	r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
	_, _, _ = procCloseTrace.Call(uintptr(s.trace))
	s.unregister()
	s.errMu.Lock()
	s.err = errno("ProcessTrace", r)
	if s.err == nil {
		s.err = errors.New("etw: session ended")
	}
	s.errMu.Unlock()
}

func (s *Session) control(code uintptr) error {
	p := newProperties(s.cfg)
	r, _, _ := procControlTrace.Call(uintptr(s.session), 0, uintptr(unsafe.Pointer(&p.props)), code)
	return errno("ControlTrace", r)
}

// Done is closed when the consumer stopped, whatever the reason.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err is the reason the session ended; valid after Done is closed.
func (s *Session) Err() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

// Stats returns lost-event counters for the session.
func (s *Session) Stats() (eventsLost, rtBuffersLost uint32, err error) {
	p := newProperties(s.cfg)
	r, _, _ := procControlTrace.Call(uintptr(s.session), 0, uintptr(unsafe.Pointer(&p.props)), controlTraceQuery)
	if err := errno("ControlTrace(query)", r); err != nil {
		return 0, 0, err
	}
	return p.props.EventsLost, p.props.RealTimeBuffersLost, nil
}

// Stop disables the providers, stops the session and waits (bounded) for the
// consumer to drain. It is idempotent.
func (s *Session) Stop() error {
	var err error
	s.stopped.Do(func() {
		for _, p := range s.cfg.Providers {
			_, _, _ = procEnableTraceEx.Call(uintptr(s.session), uintptr(unsafe.Pointer(&p.GUID)), disableProviderCtl, 0, 0, 0, 0, 0)
		}
		if cerr := s.control(controlTraceStop); cerr != nil && !errors.Is(cerr, syscall.Errno(errorWmiInstanceNotFnd)) {
			err = cerr
		}
	})
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		if err == nil {
			err = errors.New("etw: consumer did not stop within 5s")
		}
	}
	return err
}
