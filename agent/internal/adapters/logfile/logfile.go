// Package logfile es un writer con rotación por tamaño para el log del
// agente (C:\ProgramData\RansomwareShield\logs\). Solo stdlib.
package logfile

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

// Defaults: 10 MB por archivo, 5 archivos viejos.
const (
	DefaultMaxBytes = 10 << 20
	DefaultKeep     = 5
)

// Rotating escribe en path y, al pasar maxBytes, rota a path.1 ... path.keep.
type Rotating struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	keep     int
	f        *os.File
	size     int64
}

// Open abre (o crea) el archivo de log, creando el directorio si falta.
func Open(path string, maxBytes int64, keep int) (*Rotating, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if keep < 1 {
		keep = DefaultKeep
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	r := &Rotating{path: path, maxBytes: maxBytes, keep: keep}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Rotating) open() error {
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size = f, st.Size()
	return nil
}

// Write implementa io.Writer.
func (r *Rotating) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return 0, os.ErrClosed
	}
	if r.size+int64(len(p)) > r.maxBytes && r.size > 0 {
		if err := r.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *Rotating) rotate() error {
	if err := r.f.Close(); err != nil {
		return err
	}
	r.f = nil
	_ = os.Remove(fmt.Sprintf("%s.%d", r.path, r.keep))
	for i := r.keep - 1; i >= 1; i-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", r.path, i), fmt.Sprintf("%s.%d", r.path, i+1))
	}
	if err := os.Rename(r.path, r.path+".1"); err != nil && !os.IsNotExist(err) {
		// Si no se puede rotar (archivo tomado), se sigue en el mismo.
		return r.open()
	}
	return r.open()
}

// NewLogger arma un slog de texto que escribe en path (con rotación) y,
// si also no es nil, también ahí (por ejemplo os.Stderr en consola). Si el
// archivo no se puede abrir, sigue solo con also.
func NewLogger(path string, also io.Writer, level slog.Level) (*slog.Logger, func()) {
	var w io.Writer = io.Discard
	closeFn := func() {}
	if r, err := Open(path, DefaultMaxBytes, DefaultKeep); err == nil {
		w = r
		closeFn = func() { _ = r.Close() }
		if also != nil {
			w = io.MultiWriter(also, r)
		}
	} else if also != nil {
		w = also
		fmt.Fprintf(also, "aviso: no se pudo abrir el log %s: %v\n", path, err)
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})), closeFn
}

// Close cierra el archivo.
func (r *Rotating) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
