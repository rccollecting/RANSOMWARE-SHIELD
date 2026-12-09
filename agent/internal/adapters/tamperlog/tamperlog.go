// Package tamperlog es el buzón por archivo entre ShieldWatchdog y
// ShieldAgent: el watchdog agrega lo que vio (agente caído, servicio
// borrado) y el agente lo consume y emite agent_tamper. Vive en
// C:\ProgramData\RansomwareShield (ACL SYSTEM + Administrators). Solo stdlib.
package tamperlog

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

// FileName es el nombre del buzón dentro del directorio de datos.
const FileName = "watchdog-events.jsonl"

// maxLine acota cada línea leída.
const maxLine = 64 << 10

// Log implementa ports.TamperRecorder y ports.TamperInbox.
type Log struct {
	mu   sync.Mutex
	path string
}

var (
	_ ports.TamperRecorder = (*Log)(nil)
	_ ports.TamperInbox    = (*Log)(nil)
)

// New arma el buzón en dataDir.
func New(dataDir string) *Log { return &Log{path: filepath.Join(dataDir, FileName)} }

// Record agrega un evento (abre y cierra el archivo en cada escritura para
// que el agente pueda renombrarlo entre medio).
func (l *Log) Record(ev ports.TamperEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Drain consume los eventos pendientes: renombra el buzón, lo lee y lo
// borra. Si quedó un ".processing" de una corrida anterior (el agente murió
// a mitad), lo procesa primero.
func (l *Log) Drain() ([]ports.TamperEvent, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	proc := l.path + ".processing"
	var out []ports.TamperEvent
	if _, err := os.Stat(proc); err == nil {
		evs, err := readAll(proc)
		if err != nil {
			return nil, err
		}
		out = append(out, evs...)
		if err := os.Remove(proc); err != nil {
			return out, err
		}
	}
	if err := os.Rename(l.path, proc); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return out, err // el watchdog lo tiene abierto: se reintenta en el próximo ciclo
	}
	evs, err := readAll(proc)
	if err != nil {
		return out, err
	}
	out = append(out, evs...)
	return out, os.Remove(proc)
}

func readAll(path string) ([]ports.TamperEvent, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []ports.TamperEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), maxLine)
	for sc.Scan() {
		var ev ports.TamperEvent
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			// Una línea ilegible también es una señal de manipulación.
			ev = ports.TamperEvent{Source: "watchdog", What: "tamper_log_corrupt"}
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}
