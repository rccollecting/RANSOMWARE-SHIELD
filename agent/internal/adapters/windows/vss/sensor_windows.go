//go:build windows

package vss

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var (
	modNtdll                   = windows.NewLazySystemDLL("ntdll.dll")
	procNtOpenDirectoryObject  = modNtdll.NewProc("NtOpenDirectoryObject")
	procNtQueryDirectoryObject = modNtdll.NewProc("NtQueryDirectoryObject")
)

const (
	directoryQuery       = 0x0001
	statusMoreEntries    = 0x00000105
	statusNoMoreEntries  = 0x8000001A
	shadowDevicePrefix   = "harddiskvolumeshadowcopy"
	objDirInfoEntrySize  = 2 * int(unsafe.Sizeof(windows.NTUnicodeString{}))
	queryDirectoryBuffer = 64 << 10
)

// CountShadowCopies cuenta las shadow copies de todos los volúmenes
// contando los objetos \Device\HarddiskVolumeShadowCopyN del administrador
// de objetos. Es la vía más liviana: no lanza procesos (vssadmin), no usa
// WMI/COM y no depende del idioma del sistema.
func CountShadowCopies() (int, error) { return countDevices(shadowDevicePrefix) }

// countDevices cuenta objetos de \Device cuyo nombre empieza con prefix.
func countDevices(prefix string) (int, error) {
	name := windows.NTUnicodeString{}
	np, _ := windows.UTF16PtrFromString(`\Device`)
	windows.RtlInitUnicodeString(&name, np)
	oa := windows.OBJECT_ATTRIBUTES{ObjectName: &name}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var dir windows.Handle
	st, _, _ := procNtOpenDirectoryObject.Call(uintptr(unsafe.Pointer(&dir)), directoryQuery, uintptr(unsafe.Pointer(&oa)))
	if st != 0 {
		return 0, fmt.Errorf("NtOpenDirectoryObject: 0x%08x", uint32(st))
	}
	defer windows.CloseHandle(dir)
	buf := make([]byte, queryDirectoryBuffer)
	var ctx, ret uint32
	count := 0
	restart := uintptr(1)
	for {
		st, _, _ := procNtQueryDirectoryObject.Call(uintptr(dir), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, restart, uintptr(unsafe.Pointer(&ctx)), uintptr(unsafe.Pointer(&ret)))
		restart = 0
		if uint32(st) == statusNoMoreEntries {
			break
		}
		if st != 0 && st != statusMoreEntries {
			return 0, fmt.Errorf("NtQueryDirectoryObject: 0x%08x", uint32(st))
		}
		// OBJECT_DIRECTORY_INFORMATION[]: {Name, TypeName}, termina en cero.
		for off := 0; off+objDirInfoEntrySize <= len(buf); off += objDirInfoEntrySize {
			us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[off]))
			if us.Length == 0 || us.Buffer == nil {
				break
			}
			n := strings.ToLower(windows.UTF16ToString(unsafe.Slice(us.Buffer, us.Length/2)))
			if strings.HasPrefix(n, prefix) {
				count++
			}
		}
		if st != statusMoreEntries {
			break
		}
	}
	return count, nil
}

// Sensor sondea la cantidad de shadow copies.
type Sensor struct {
	every  time.Duration
	count  func() (int, error)
	log    *slog.Logger
	status atomic.Value
	last   atomic.Int64
}

// New crea el sensor (sondeo cada 30 s por defecto).
func New(every time.Duration, logger *slog.Logger) *Sensor {
	if every <= 0 {
		every = 30 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	s := &Sensor{every: every, count: CountShadowCopies, log: logger.With("sensor", "vss")}
	s.status.Store("starting")
	s.last.Store(-1)
	return s
}

// Name implementa ports.SignalSource.
func (s *Sensor) Name() string { return "vss" }

// Status implementa ports.SignalSource.
func (s *Sensor) Status() string { return s.status.Load().(string) }

// LastCount devuelve el último conteo (-1 si todavía no hay).
func (s *Sensor) LastCount() int { return int(s.last.Load()) }

// Run sondea hasta que ctx se cancela.
func (s *Sensor) Run(ctx context.Context, out chan<- shieldv1.Signal) error {
	var d DropDetector
	t := time.NewTicker(s.every)
	defer t.Stop()
	probe := func(now time.Time) bool {
		n, err := s.count()
		if err != nil {
			s.status.Store("degraded: " + err.Error())
			return true
		}
		s.status.Store("ok")
		s.last.Store(int64(n))
		sig, ok := d.Observe(now, n)
		if !ok {
			return true
		}
		sig.Detail["method"] = "device_objects"
		s.log.Warn("bajó la cantidad de shadow copies", "previous", sig.Detail["previous"], "current", n)
		select {
		case out <- sig:
			return true
		case <-ctx.Done():
			return false
		}
	}
	if !probe(time.Now()) {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-t.C:
			if !probe(now) {
				return nil
			}
		}
	}
}
