//go:build windows

package evtlog

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWevtapi       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtSubscribe = modWevtapi.NewProc("EvtSubscribe")
	procEvtNext      = modWevtapi.NewProc("EvtNext")
	procEvtRender    = modWevtapi.NewProc("EvtRender")
	procEvtClose     = modWevtapi.NewProc("EvtClose")
)

const (
	evtSubscribeToFutureEvents = 1
	evtRenderEventXML          = 1
	errNoMoreItems             = syscall.Errno(259)
	// errInvalidOperation es lo que devuelve EvtNext en modo pull si se lo
	// llama sin que la señal esté activa (ya no hay nada para leer).
	errInvalidOperation   = syscall.Errno(4317)
	errInsufficientBuffer = syscall.Errno(122)
	// ErrChannelNotFound es ERROR_EVT_CHANNEL_NOT_FOUND.
	errChannelNotFound = syscall.Errno(15007)
)

// ErrChannelMissing indica que el canal no existe (por ejemplo, Defender
// desinstalado o canal deshabilitado).
var ErrChannelMissing = errors.New("evtlog: el canal no existe")

// subscription es una suscripción "pull": EvtSubscribe con un evento de
// señal y EvtNext para leer. Sin callbacks hacia Go.
type subscription struct {
	h      uintptr
	signal windows.Handle
	buf    []uint16
}

func subscribe(channel, query string) (*subscription, error) {
	ev, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return nil, err
	}
	cp, _ := windows.UTF16PtrFromString(channel)
	qp, _ := windows.UTF16PtrFromString(query)
	h, _, e := procEvtSubscribe.Call(0, uintptr(ev), uintptr(unsafe.Pointer(cp)), uintptr(unsafe.Pointer(qp)), 0, 0, 0, evtSubscribeToFutureEvents)
	if h == 0 {
		_ = windows.CloseHandle(ev)
		if errors.Is(e, errChannelNotFound) {
			return nil, fmt.Errorf("%w: %s", ErrChannelMissing, channel)
		}
		return nil, fmt.Errorf("EvtSubscribe(%s): %w", channel, e)
	}
	return &subscription{h: h, signal: ev, buf: make([]uint16, 16384)}, nil
}

// wait espera a que haya eventos o pase timeoutMs. Devuelve true si la
// señal se activó: recién ahí se puede llamar a EvtNext.
func (s *subscription) wait(timeoutMs uint32) bool {
	ev, err := windows.WaitForSingleObject(s.signal, timeoutMs)
	return err == nil && ev == windows.WAIT_OBJECT_0
}

// drain lee todos los eventos pendientes y llama fn con su XML.
func (s *subscription) drain(fn func(xml string)) error {
	_ = windows.ResetEvent(s.signal)
	var handles [32]uintptr
	for {
		var n uint32
		r, _, e := procEvtNext.Call(s.h, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])), 0, 0, uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			if errors.Is(e, errNoMoreItems) || errors.Is(e, errInvalidOperation) {
				return nil
			}
			return fmt.Errorf("EvtNext: %w", e)
		}
		for i := uint32(0); i < n; i++ {
			x, err := s.render(handles[i])
			_, _, _ = procEvtClose.Call(handles[i])
			if err == nil {
				fn(x)
			}
		}
	}
}

func (s *subscription) render(h uintptr) (string, error) {
	for {
		var used, props uint32
		r, _, e := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(s.buf)*2), uintptr(unsafe.Pointer(&s.buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			return windows.UTF16ToString(s.buf[:used/2]), nil
		}
		if errors.Is(e, errInsufficientBuffer) && used/2 > uint32(len(s.buf)) && used < 16<<20 {
			s.buf = make([]uint16, used/2+1)
			continue
		}
		return "", fmt.Errorf("EvtRender: %w", e)
	}
}

func (s *subscription) close() {
	if s.h != 0 {
		_, _, _ = procEvtClose.Call(s.h)
		s.h = 0
	}
	if s.signal != 0 {
		_ = windows.CloseHandle(s.signal)
		s.signal = 0
	}
}

// ServiceStartType consulta el tipo de inicio actual de un servicio.
func ServiceStartType(name string) (uint32, bool) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, false
	}
	defer windows.CloseServiceHandle(m)
	np, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false
	}
	s, err := windows.OpenService(m, np, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return 0, false
	}
	defer windows.CloseServiceHandle(s)
	var need uint32
	_ = windows.QueryServiceConfig(s, nil, 0, &need)
	if need == 0 {
		return 0, false
	}
	buf := make([]byte, need)
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if err := windows.QueryServiceConfig(s, cfg, need, &need); err != nil {
		return 0, false
	}
	return cfg.StartType, true
}
