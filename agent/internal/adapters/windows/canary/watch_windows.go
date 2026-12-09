//go:build windows

package canary

import (
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

const (
	notifyBufSize = 64 << 10
	// FILE_NOTIFY_CHANGE_FILE_NAME | LAST_WRITE | SIZE. Last access is
	// deliberately absent: reads must never raise anything.
	notifyFilter = 0x1 | 0x10 | 0x8
)

// DirWatcher implements Watcher with ReadDirectoryChangesW, one blocking
// reader per directory. It needs no privileges and does not depend on ETW.
// Overflowed buffers drop events; the 60 s hash check covers those.
type DirWatcher struct {
	match func(string) bool
	now   func() time.Time
	out   chan FileEvent

	mu    sync.Mutex
	dirs  map[string]*dirReader
	close bool
}

type dirReader struct {
	handle windows.Handle
	done   chan struct{}
	stop   bool
}

// NewDirWatcher returns a watcher forwarding only paths for which match is
// true (typically Sensor.Matches). now defaults to time.Now.
func NewDirWatcher(match func(string) bool, now func() time.Time) *DirWatcher {
	if now == nil {
		now = time.Now
	}
	return &DirWatcher{match: match, now: now, out: make(chan FileEvent, 256), dirs: map[string]*dirReader{}}
}

// Events implements Watcher.
func (w *DirWatcher) Events() <-chan FileEvent { return w.out }

// Set implements Watcher: it starts readers for new directories and stops
// the ones no longer listed.
func (w *DirWatcher) Set(dirs []string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.close {
		return nil
	}
	want := map[string]string{}
	for _, d := range dirs {
		want[normPath(d)] = d
	}
	for k, r := range w.dirs {
		if _, ok := want[k]; !ok {
			r.cancel()
			delete(w.dirs, k)
		}
	}
	var firstErr error
	for k, d := range want {
		if _, ok := w.dirs[k]; ok {
			continue
		}
		r, err := w.open(d)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		w.dirs[k] = r
	}
	return firstErr
}

// Close stops every reader.
func (w *DirWatcher) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.close = true
	for k, r := range w.dirs {
		r.cancel()
		delete(w.dirs, k)
	}
}

func (r *dirReader) cancel() {
	r.stop = true
	_ = windows.CancelIoEx(r.handle, nil)
}

func (w *DirWatcher) open(dir string) (*dirReader, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	r := &dirReader{handle: h, done: make(chan struct{})}
	go w.read(dir, r)
	return r, nil
}

func (w *DirWatcher) read(dir string, r *dirReader) {
	defer close(r.done)
	defer windows.CloseHandle(r.handle)
	buf := make([]byte, notifyBufSize)
	for {
		var n uint32
		err := windows.ReadDirectoryChanges(r.handle, &buf[0], uint32(len(buf)), false, notifyFilter, &n, nil, 0)
		w.mu.Lock()
		stopped := r.stop
		w.mu.Unlock()
		if err != nil || stopped {
			return // directory gone, or cancelled; the next Set reopens it
		}
		for _, ev := range parseNotify(dir, buf[:n], w.now()) {
			if !(ev.Path != "" && w.match(ev.Path)) && !(ev.OldPath != "" && w.match(ev.OldPath)) {
				continue
			}
			select {
			case w.out <- ev:
			default: // consumer is behind; the hash check is the backstop
			}
		}
	}
}
