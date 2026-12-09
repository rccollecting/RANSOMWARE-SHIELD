//go:build windows

package canary

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

// DirChange es una notificación de ReadDirectoryChangesW.
type DirChange struct {
	Dir      string
	Changes  []Notify
	Overflow bool // se perdieron notificaciones: hay que revisar toda la carpeta
	Lost     bool // la carpeta dejó de estar vigilada (borrada, error)
}

const rdcwFilter = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_LAST_WRITE | windows.FILE_NOTIFY_CHANGE_SIZE

type dirWatch struct {
	dir     string
	h       windows.Handle
	ov      windows.Overlapped
	buf     []byte
	closing bool
}

// Watcher vigila carpetas (no recursivo) con ReadDirectoryChangesW
// asincrónico sobre un único puerto de completion: una sola goroutine para
// todas las carpetas.
type Watcher struct {
	port windows.Handle
	out  chan<- DirChange

	mu      sync.Mutex
	watches map[uintptr]*dirWatch
	byDir   map[string]uintptr
	next    uintptr
	done    chan struct{}
	closed  bool
}

// NewWatcher crea el watcher y arranca su goroutine.
func NewWatcher(out chan<- DirChange) (*Watcher, error) {
	port, err := windows.CreateIoCompletionPort(windows.InvalidHandle, 0, 0, 1)
	if err != nil {
		return nil, err
	}
	w := &Watcher{port: port, out: out, watches: map[uintptr]*dirWatch{}, byDir: map[string]uintptr{}, next: 1, done: make(chan struct{})}
	go w.loop()
	return w, nil
}

// Set deja vigiladas exactamente estas carpetas. Devuelve las que no se
// pudieron vigilar.
func (w *Watcher) Set(dirs []string) []error {
	want := map[string]string{}
	for _, d := range dirs {
		want[strings.ToLower(filepath.Clean(d))] = filepath.Clean(d)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	for k, key := range w.byDir {
		if _, ok := want[k]; !ok {
			w.stopLocked(key)
		}
	}
	var errs []error
	for k, d := range want {
		if _, ok := w.byDir[k]; ok {
			continue
		}
		if err := w.addLocked(k, d); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// Dirs devuelve las carpetas vigiladas.
func (w *Watcher) Dirs() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.byDir)
}

func (w *Watcher) addLocked(k, dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return &dirError{dir, err}
	}
	key := w.next
	w.next++
	if _, err := windows.CreateIoCompletionPort(h, w.port, key, 0); err != nil {
		windows.CloseHandle(h)
		return &dirError{dir, err}
	}
	dw := &dirWatch{dir: dir, h: h, buf: make([]byte, 16<<10)}
	if err := w.arm(dw); err != nil {
		windows.CloseHandle(h)
		return &dirError{dir, err}
	}
	w.watches[key] = dw
	w.byDir[k] = key
	return nil
}

type dirError struct {
	dir string
	err error
}

func (e *dirError) Error() string { return e.dir + ": " + e.err.Error() }
func (e *dirError) Unwrap() error { return e.err }

func (w *Watcher) arm(dw *dirWatch) error {
	dw.ov = windows.Overlapped{}
	return windows.ReadDirectoryChanges(dw.h, &dw.buf[0], uint32(len(dw.buf)), false, rdcwFilter, nil, &dw.ov, 0)
}

// stopLocked cancela la lectura pendiente; la goroutine cierra el handle
// cuando llega la completion abortada (recién ahí se puede soltar el buffer).
func (w *Watcher) stopLocked(key uintptr) {
	dw := w.watches[key]
	if dw == nil {
		return
	}
	delete(w.byDir, strings.ToLower(dw.dir))
	dw.closing = true
	windows.CancelIoEx(dw.h, &dw.ov)
}

func (w *Watcher) loop() {
	defer close(w.done)
	for {
		var n uint32
		var key uintptr
		var ov *windows.Overlapped
		err := windows.GetQueuedCompletionStatus(w.port, &n, &key, &ov, windows.INFINITE)
		if ov == nil {
			return // puerto cerrado
		}
		w.mu.Lock()
		dw := w.watches[key]
		if dw == nil {
			w.mu.Unlock()
			continue
		}
		if dw.closing {
			windows.CloseHandle(dw.h)
			delete(w.watches, key)
			last := w.closed && len(w.watches) == 0
			w.mu.Unlock()
			if last {
				return
			}
			continue
		}
		var ch DirChange
		ch.Dir = dw.dir
		switch {
		case err != nil:
			// La carpeta se borró o se perdió el acceso.
			windows.CloseHandle(dw.h)
			delete(w.watches, key)
			delete(w.byDir, strings.ToLower(dw.dir))
			ch.Lost = true
		case n == 0:
			ch.Overflow = true
		default:
			ch.Changes = ParseNotify(dw.buf[:n])
		}
		if !ch.Lost {
			if aerr := w.arm(dw); aerr != nil {
				windows.CloseHandle(dw.h)
				delete(w.watches, key)
				delete(w.byDir, strings.ToLower(dw.dir))
				ch.Lost = true
			}
		}
		w.mu.Unlock()
		select {
		case w.out <- ch:
		default:
			// Consumidor atrasado: el chequeo de hash de 60 s lo cubre.
		}
	}
}

// Close cancela todo y espera a que la goroutine termine.
func (w *Watcher) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	for key := range w.watches {
		w.stopLocked(key)
	}
	empty := len(w.watches) == 0
	w.mu.Unlock()
	if !empty {
		// Esperamos las completions abortadas (liberan los buffers); si no
		// llegan, cerrar el puerto despierta igual a la goroutine.
		select {
		case <-w.done:
		case <-time.After(2 * time.Second):
		}
	}
	err := windows.CloseHandle(w.port)
	<-w.done
	return err
}
