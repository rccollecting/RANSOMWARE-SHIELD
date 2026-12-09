//go:build windows

package defender

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"ransomware-shield/agent/internal/domain"
)

// ErrUnavailable means the Defender channel does not exist or is not
// readable: the agent reports "Defender no disponible" and carries on.
var ErrUnavailable = errors.New("defender: channel not available")

var (
	wevtapi          = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtSubscribe = wevtapi.NewProc("EvtSubscribe")
	procEvtNext      = wevtapi.NewProc("EvtNext")
	procEvtRender    = wevtapi.NewProc("EvtRender")
	procEvtClose     = wevtapi.NewProc("EvtClose")
)

const (
	evtSubscribeToFutureEvents = 1
	evtRenderEventXML          = 1
)

// Source subscribes to the Defender channel and implements ports.SignalSource.
// On a host without Defender, Run returns ErrUnavailable at once.
type Source struct{}

// Run pulls new events until ctx is done.
func (Source) Run(ctx context.Context, out chan<- domain.Signal) error {
	ev, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ch, _ := windows.UTF16PtrFromString(Channel)
	q, _ := windows.UTF16PtrFromString("*")
	sub, _, e := procEvtSubscribe.Call(0, uintptr(ev), uintptr(unsafe.Pointer(ch)), uintptr(unsafe.Pointer(q)),
		0, 0, 0, evtSubscribeToFutureEvents)
	if sub == 0 {
		return fmt.Errorf("%w: %v", ErrUnavailable, e)
	}
	defer procEvtClose.Call(sub)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if r, _ := windows.WaitForSingleObject(ev, 500); r != windows.WAIT_OBJECT_0 {
			continue
		}
		for {
			var h [16]uintptr
			var n uint32
			if r, _, _ := procEvtNext.Call(sub, uintptr(len(h)), uintptr(unsafe.Pointer(&h[0])), 0, 0, uintptr(unsafe.Pointer(&n))); r == 0 {
				break
			}
			for _, eh := range h[:n] {
				if raw, err := render(eh); err == nil {
					if s, ok, err := Parse(raw); err == nil && ok {
						select {
						case out <- s:
						case <-ctx.Done():
						}
					}
				}
				procEvtClose.Call(eh)
			}
		}
	}
}

func render(h uintptr) ([]byte, error) {
	var used, props uint32
	buf := make([]uint16, 4096)
	call := func() uintptr {
		r, _, _ := procEvtRender.Call(0, h, evtRenderEventXML, uintptr(len(buf)*2),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		return r
	}
	if call() == 0 {
		if int(used) <= len(buf)*2 {
			return nil, errors.New("evtrender failed")
		}
		buf = make([]uint16, used/2+1)
		if call() == 0 {
			return nil, errors.New("evtrender failed")
		}
	}
	return []byte(windows.UTF16ToString(buf)), nil
}
