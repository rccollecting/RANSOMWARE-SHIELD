//go:build windows && integration

package canary

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatcherReadDirectoryChanges(t *testing.T) {
	dir := t.TempDir()
	out := make(chan DirChange, 16)
	w, err := NewWatcher(out)
	if err != nil {
		t.Fatal(err)
	}
	if errs := w.Set([]string{dir}); len(errs) > 0 {
		t.Fatal(errs)
	}
	p := filepath.Join(dir, "!0Prueba_0001.docx")
	if err := os.WriteFile(p, []byte("hola"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	deadline := time.After(3 * time.Second)
wait:
	for {
		select {
		case ch := <-out:
			for _, n := range ch.Changes {
				t.Logf("%s: acción %d %q", ch.Dir, n.Action, n.Name)
				got[actionName(n.Action)+":"+n.Name] = true
			}
			if got["added:!0Prueba_0001.docx"] {
				break wait
			}
		case <-deadline:
			t.Fatalf("sin notificaciones: %v", got)
		}
	}
	// Quitar la carpeta de la vigilancia y cerrar sin colgarse.
	w.Set(nil)
	time.Sleep(100 * time.Millisecond)
	if w.Dirs() != 0 {
		t.Fatal("la carpeta sigue vigilada")
	}
	w.Set([]string{dir})
	done := make(chan struct{})
	go func() { w.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close se colgó")
	}
}
