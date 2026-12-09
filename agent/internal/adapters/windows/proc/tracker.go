package proc

import (
	"strings"
	"sync"
	"time"
)

// Tracker lleva el estado del sensor de procesos: qué procesos ya se
// evaluaron (llegan dos eventos por proceso: Kernel-Process y MOF), cuáles
// son descendientes del agente (se ignoran) y las líneas de comandos
// recientes que tocan servicios (para atribuir un PID a los eventos del
// SCM). Lógica pura.
type Tracker struct {
	OwnPID uint32
	// Same es la tolerancia para decidir que dos eventos de inicio con el
	// mismo PID son el mismo proceso.
	Same time.Duration
	// Keep es cuánto se recuerdan las líneas que tocan servicios.
	Keep time.Duration

	mu        sync.Mutex
	evaluated map[uint32]time.Time
	own       map[uint32]bool
	recent    []recentCmd
}

type recentCmd struct {
	pid      uint32
	ts       time.Time
	services []string
}

// NewTracker crea el tracker.
func NewTracker(ownPID uint32) *Tracker {
	return &Tracker{
		OwnPID: ownPID, Same: 5 * time.Second, Keep: 2 * time.Minute,
		evaluated: map[uint32]time.Time{}, own: map[uint32]bool{},
	}
}

// OwnTree informa si el proceso es el agente o desciende de él, y lo
// registra como tal.
func (t *Tracker) OwnTree(pid, ppid uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if pid == t.OwnPID || t.own[pid] {
		return true
	}
	if ppid != 0 && (ppid == t.OwnPID || t.own[ppid]) {
		t.own[pid] = true
		return true
	}
	return false
}

// Evaluated informa si ya se evaluó este proceso (mismo PID, inicio
// cercano).
func (t *Tracker) Evaluated(pid uint32, start time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	ts, ok := t.evaluated[pid]
	if !ok {
		return false
	}
	d := start.Sub(ts)
	if d < 0 {
		d = -d
	}
	return d <= t.Same
}

// MarkEvaluated registra la evaluación.
func (t *Tracker) MarkEvaluated(pid uint32, start time.Time) {
	t.mu.Lock()
	t.evaluated[pid] = start
	t.mu.Unlock()
}

// Exited olvida un proceso que terminó.
func (t *Tracker) Exited(pid uint32) {
	t.mu.Lock()
	delete(t.own, pid)
	t.mu.Unlock()
}

// Remember guarda la línea de comandos si detiene o reconfigura servicios.
func (t *Tracker) Remember(pid uint32, cmd string, ts time.Time) {
	svcs := ServiceTargets(cmd)
	if len(svcs) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recent = append(t.recent, recentCmd{pid: pid, ts: ts, services: svcs})
	if len(t.recent) > 256 {
		t.recent = t.recent[len(t.recent)-256:]
	}
}

// AttributeService busca el último proceso que pidió detener o
// reconfigurar el servicio antes de at (con 2 min de margen).
func (t *Tracker) AttributeService(service string, at time.Time) (uint32, bool) {
	s := strings.ToLower(service)
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := len(t.recent) - 1; i >= 0; i-- {
		r := t.recent[i]
		if r.ts.After(at.Add(5*time.Second)) || at.Sub(r.ts) > t.Keep {
			continue
		}
		for _, x := range r.services {
			if x == s || (strings.HasSuffix(x, "*") && strings.HasPrefix(s, strings.TrimSuffix(x, "*"))) {
				return r.pid, true
			}
		}
	}
	return 0, false
}

// GC descarta estado viejo.
func (t *Tracker) GC(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for pid, ts := range t.evaluated {
		if now.Sub(ts) > 10*time.Minute {
			delete(t.evaluated, pid)
		}
	}
	keep := t.recent[:0]
	for _, r := range t.recent {
		if now.Sub(r.ts) <= t.Keep {
			keep = append(keep, r)
		}
	}
	t.recent = keep
}
