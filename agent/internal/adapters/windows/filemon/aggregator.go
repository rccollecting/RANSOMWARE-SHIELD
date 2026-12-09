// Package filemon agrega la actividad de archivos por proceso en ventanas
// de 10 s y emite mass_file_modification, extension_change_burst y
// ransom_note_created (design §4.3). El agregador es lógica pura.
package filemon

import (
	"hash/maphash"
	"strconv"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Op es la operación observada.
type Op uint8

// Operaciones que cuentan.
const (
	OpWrite Op = iota + 1
	OpRename
	OpCreateNew
)

// Event es una operación de archivo atribuida a un PID.
type Event struct {
	PID     uint32
	TS      time.Time
	Op      Op
	Path    string // ruta del archivo (vieja, en un renombre)
	NewPath string // ruta nueva (solo renombres)
}

// Config son los umbrales (design §4.3). Los ceros toman el default.
type Config struct {
	Window          time.Duration // 10 s
	MassFiles       int           // 200 escrituras o renombres...
	MassFolders     int           // ...en 5 carpetas
	ExtBurst        int           // 50 renombres a la misma extensión nueva
	NoteFolders     int           // mismo nombre de nota en 5 carpetas
	Cooldown        time.Duration // una señal por PID y tipo cada 10 s
	MaxPIDs         int           // procesos seguidos a la vez
	MaxPerPID       int           // entradas por mapa por proceso
	MinPID          uint32        // PIDs <= MinPID se ignoran (System, Idle)
	ExcludeRoot     []string      // carpetas bajo la raíz del volumen (minúscula, con \ final)
	ExcludeAnywhere []string      // fragmentos en cualquier parte de la ruta
}

// DefaultConfig devuelve los umbrales del design.
func DefaultConfig() Config {
	return Config{
		Window:      10 * time.Second,
		MassFiles:   200,
		MassFolders: 5,
		ExtBurst:    50,
		NoteFolders: 5,
		Cooldown:    10 * time.Second,
		MaxPIDs:     4096,
		MaxPerPID:   20000,
		MinPID:      4,
		// Ruido del sistema: Windows Update, instaladores, cachés. El
		// ransomware casi nunca cifra acá (dejaría el equipo sin arrancar).
		ExcludeRoot: []string{
			`\windows\`, `\program files\`, `\program files (x86)\`, `\programdata\microsoft\`,
			`\system volume information\`, `\$recycle.bin\`, `\$extend\`, `\programdata\ransomwareshield\`,
		},
		ExcludeAnywhere: []string{
			`\appdata\local\temp\`, `\appdata\local\microsoft\`, `\appdata\local\packages\`,
			`\appdata\locallow\`, `\appdata\local\google\chrome\user data\`,
			`\appdata\local\microsoft\edge\user data\`, `\appdata\roaming\mozilla\firefox\profiles\`,
			`\inetcache\`, `\windows\winsxs\`,
		},
	}
}

func (c *Config) defaults() {
	d := DefaultConfig()
	if c.Window <= 0 {
		c.Window = d.Window
	}
	if c.MassFiles <= 0 {
		c.MassFiles = d.MassFiles
	}
	if c.MassFolders <= 0 {
		c.MassFolders = d.MassFolders
	}
	if c.ExtBurst <= 0 {
		c.ExtBurst = d.ExtBurst
	}
	if c.NoteFolders <= 0 {
		c.NoteFolders = d.NoteFolders
	}
	if c.Cooldown <= 0 {
		c.Cooldown = d.Cooldown
	}
	if c.MaxPIDs <= 0 {
		c.MaxPIDs = d.MaxPIDs
	}
	if c.MaxPerPID <= 0 {
		c.MaxPerPID = d.MaxPerPID
	}
}

// Finding es una señal cruda lista para mandar.
type Finding struct {
	Type   shieldv1.SignalType
	PID    uint32
	TS     time.Time
	Path   string
	Detail map[string]string
}

// Signal convierte el hallazgo en una señal cruda del contrato.
func (f Finding) Signal() shieldv1.Signal {
	return shieldv1.Signal{TS: f.TS, Type: f.Type, PID: f.PID, Path: f.Path, Detail: f.Detail}
}

type stamped = map[uint64]time.Time

type pidState struct {
	files    stamped
	folders  stamped
	exts     map[string]stamped
	notes    map[string]stamped
	lastPath string
	lastExt  string
	lastSeen time.Time
	emitted  map[shieldv1.SignalType]time.Time
}

// Aggregator lleva el estado por PID. No es seguro para uso concurrente.
type Aggregator struct {
	cfg  Config
	seed maphash.Seed
	pids map[uint32]*pidState
}

// NewAggregator crea el agregador.
func NewAggregator(cfg Config) *Aggregator {
	cfg.defaults()
	return &Aggregator{cfg: cfg, seed: maphash.MakeSeed(), pids: map[uint32]*pidState{}}
}

// Tracked informa cuántos PIDs tienen estado (para tests y métricas).
func (a *Aggregator) Tracked() int { return len(a.pids) }

func (a *Aggregator) hash(s string) uint64 { return maphash.String(a.seed, strings.ToLower(s)) }

// relPath devuelve la ruta sin el prefijo de volumen, en minúscula y
// empezando con \ (\Device\HarddiskVolume3\Users\x -> \users\x).
func relPath(p string) string {
	low := strings.ToLower(p)
	switch {
	case strings.HasPrefix(low, `\device\mup\`):
		return afterNth(low, '\\', 5)
	case strings.HasPrefix(low, `\device\`):
		return afterNth(low, '\\', 3)
	case strings.HasPrefix(low, `\\`):
		return afterNth(low, '\\', 4)
	case len(low) >= 2 && low[1] == ':':
		return low[2:]
	}
	return low
}

// afterNth devuelve el resto de s desde la n-ésima ocurrencia de sep
// (incluida).
func afterNth(s string, sep byte, n int) string {
	c := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			c++
			if c == n {
				return s[i:]
			}
		}
	}
	return `\`
}

func (a *Aggregator) excluded(p string) bool {
	rel := relPath(p)
	for _, x := range a.cfg.ExcludeRoot {
		if strings.HasPrefix(rel, x) {
			return true
		}
	}
	for _, x := range a.cfg.ExcludeAnywhere {
		if strings.Contains(rel, x) {
			return true
		}
	}
	return false
}

func splitPath(p string) (dir, base string) {
	i := strings.LastIndexByte(p, '\\')
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}

func extOf(base string) string {
	i := strings.LastIndexByte(base, '.')
	if i <= 0 || i == len(base)-1 {
		return ""
	}
	return strings.ToLower(base[i:])
}

// tempExts son extensiones de archivos temporales o descargas a medias: un
// renombre desde o hacia ellas no es un cambio de extensión sospechoso.
var tempExts = map[string]bool{
	".tmp": true, ".temp": true, ".part": true, ".partial": true, ".crdownload": true,
	".download": true, ".!ut": true, ".opdownload": true,
}

func (a *Aggregator) state(pid uint32, ts time.Time) *pidState {
	st := a.pids[pid]
	if st == nil {
		if len(a.pids) >= a.cfg.MaxPIDs {
			a.evictOldest()
		}
		st = &pidState{
			files: stamped{}, folders: stamped{},
			exts: map[string]stamped{}, notes: map[string]stamped{},
			emitted: map[shieldv1.SignalType]time.Time{},
		}
		a.pids[pid] = st
	}
	st.lastSeen = ts
	return st
}

func (a *Aggregator) evictOldest() {
	var oldest uint32
	var ot time.Time
	first := true
	for pid, st := range a.pids {
		if first || st.lastSeen.Before(ot) {
			oldest, ot, first = pid, st.lastSeen, false
		}
	}
	delete(a.pids, oldest)
}

func (a *Aggregator) put(m stamped, k uint64, ts time.Time) {
	if len(m) >= a.cfg.MaxPerPID {
		if _, ok := m[k]; !ok {
			return // ya pasó todos los umbrales; no crecemos más
		}
	}
	m[k] = ts
}

// Add registra un evento y devuelve los hallazgos que dispara.
func (a *Aggregator) Add(e Event) []Finding {
	if e.PID <= a.cfg.MinPID {
		return nil
	}
	target := e.Path
	if e.Op == OpRename {
		target = e.NewPath
	}
	if target == "" || a.excluded(target) {
		return nil
	}
	st := a.state(e.PID, e.TS)
	var out []Finding
	dir, base := splitPath(target)
	switch e.Op {
	case OpWrite, OpRename:
		a.put(st.files, a.hash(target), e.TS)
		a.put(st.folders, a.hash(dir), e.TS)
		st.lastPath = target
		if e.Op == OpRename {
			newExt := extOf(base)
			oldExt := ""
			oldBase := ""
			if e.Path != "" {
				_, oldBase = splitPath(e.Path)
				oldExt = extOf(oldBase)
			}
			if newExt != "" && newExt != oldExt && !tempExts[newExt] && !tempExts[oldExt] &&
				!strings.HasPrefix(oldBase, "~") && !strings.HasPrefix(base, "~") {
				m := st.exts[newExt]
				if m == nil {
					m = stamped{}
					st.exts[newExt] = m
				}
				a.put(m, a.hash(target), e.TS)
				if len(m) >= a.cfg.ExtBurst {
					st.lastExt = newExt
					if f, ok := a.emit(st, e.PID, e.TS, shieldv1.SigExtensionChangeBurst, target, map[string]string{
						"extension": newExt,
						"renames":   strconv.Itoa(len(m)),
						"window_s":  strconv.Itoa(int(a.cfg.Window / time.Second)),
					}); ok {
						out = append(out, f)
					}
				}
			}
		}
		if len(st.files) >= a.cfg.MassFiles && len(st.folders) >= a.cfg.MassFolders {
			if f, ok := a.emit(st, e.PID, e.TS, shieldv1.SigMassFileModification, target, map[string]string{
				"files":    strconv.Itoa(len(st.files)),
				"folders":  strconv.Itoa(len(st.folders)),
				"window_s": strconv.Itoa(int(a.cfg.Window / time.Second)),
			}); ok {
				out = append(out, f)
			}
		}
	case OpCreateNew:
		if IsKnownRansomNote(base) {
			if f, ok := a.emit(st, e.PID, e.TS, shieldv1.SigRansomNoteCreated, target, map[string]string{
				"note_name": base,
				"rule":      "known_pattern",
			}); ok {
				out = append(out, f)
			}
		}
		if isNoteCandidate(base) {
			key := strings.ToLower(base)
			m := st.notes[key]
			if m == nil {
				m = stamped{}
				st.notes[key] = m
			}
			a.put(m, a.hash(dir), e.TS)
			if len(m) >= a.cfg.NoteFolders {
				if f, ok := a.emit(st, e.PID, e.TS, shieldv1.SigRansomNoteCreated, target, map[string]string{
					"note_name": base,
					"rule":      "same_name_folders",
					"folders":   strconv.Itoa(len(m)),
					"window_s":  strconv.Itoa(int(a.cfg.Window / time.Second)),
				}); ok {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

func (a *Aggregator) emit(st *pidState, pid uint32, ts time.Time, t shieldv1.SignalType, path string, detail map[string]string) (Finding, bool) {
	if last, ok := st.emitted[t]; ok && ts.Sub(last) < a.cfg.Cooldown {
		return Finding{}, false
	}
	st.emitted[t] = ts
	return Finding{Type: t, PID: pid, TS: ts, Path: path, Detail: detail}, true
}

// Tick descarta lo más viejo que la ventana y los PIDs sin actividad.
// Se llama cada ~1 s.
func (a *Aggregator) Tick(now time.Time) {
	cut := now.Add(-a.cfg.Window)
	for pid, st := range a.pids {
		prune(st.files, cut)
		prune(st.folders, cut)
		for k, m := range st.exts {
			if prune(m, cut) == 0 {
				delete(st.exts, k)
			}
		}
		for k, m := range st.notes {
			if prune(m, cut) == 0 {
				delete(st.notes, k)
			}
		}
		if st.lastSeen.Before(cut) && now.Sub(st.lastSeen) > a.cfg.Cooldown+a.cfg.Window {
			delete(a.pids, pid)
		}
	}
}

func prune(m stamped, cut time.Time) int {
	for k, ts := range m {
		if ts.Before(cut) {
			delete(m, k)
		}
	}
	return len(m)
}
