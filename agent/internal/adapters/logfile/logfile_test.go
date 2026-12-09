package logfile

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "agent.log")
	r, err := Open(path, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	line := []byte(strings.Repeat("x", 39) + "\n") // 40 bytes
	for i := 0; i < 10; i++ {
		if _, err := r.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + ".1", path + ".2"} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("falta %s: %v", p, err)
		}
		if st.Size() > 100 {
			t.Fatalf("%s pasó el tope: %d", p, st.Size())
		}
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Fatal("debía conservar solo 2 archivos viejos")
	}
	if _, err := r.Write(line); err == nil {
		t.Fatal("escribir cerrado debe fallar")
	}
}

func TestNewLoggerFallsBackToConsole(t *testing.T) {
	var sb strings.Builder
	dir := t.TempDir()
	blocker := filepath.Join(dir, "no-soy-dir")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	log, closeFn := NewLogger(filepath.Join(blocker, "agent.log"), &sb, slog.LevelInfo)
	defer closeFn()
	log.Info("hola")
	if !strings.Contains(sb.String(), "no se pudo abrir el log") || !strings.Contains(sb.String(), "msg=hola") {
		t.Fatalf("salida: %q", sb.String())
	}

	ok := filepath.Join(dir, "logs", "agent.log")
	log2, close2 := NewLogger(ok, nil, slog.LevelInfo)
	log2.Info("guardado", "k", "v")
	close2()
	raw, _ := os.ReadFile(ok)
	if !strings.Contains(string(raw), "msg=guardado k=v") {
		t.Fatalf("archivo: %q", raw)
	}
}
