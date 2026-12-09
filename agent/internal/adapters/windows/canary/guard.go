package canary

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Index mapea rutas de canarios (largas y alias 8.3) a su entrada.
type Index struct {
	byPath map[string]*Entry
	byDir  map[string]map[string]*Entry
}

// NewIndex arma el índice. aliases devuelve otras formas de la misma ruta
// (8.3 corta y larga): ETW informa la ruta tal como la escribió quien abrió
// el archivo (puede venir corta, C:\Users\ADMINI~1\...) o normalizada.
func NewIndex(entries []Entry, aliases func(path string) []string) *Index {
	ix := &Index{byPath: map[string]*Entry{}, byDir: map[string]map[string]*Entry{}}
	for i := range entries {
		e := &entries[i]
		if e.Retiring {
			continue
		}
		ix.add(e.Path, e)
		if aliases != nil {
			for _, a := range aliases(e.Path) {
				if a != "" && !strings.EqualFold(a, e.Path) {
					ix.add(a, e)
				}
			}
		}
	}
	return ix
}

func (ix *Index) add(p string, e *Entry) {
	k := strings.ToLower(p)
	ix.byPath[k] = e
	d, b := splitLower(k)
	m := ix.byDir[d]
	if m == nil {
		m = map[string]*Entry{}
		ix.byDir[d] = m
	}
	m[b] = e
}

func splitLower(k string) (dir, base string) {
	i := strings.LastIndexByte(k, '\\')
	if i < 0 {
		return "", k
	}
	d := k[:i]
	if len(d) == 2 && d[1] == ':' {
		d += `\`
	}
	return d, k[i+1:]
}

// Lookup busca por ruta completa (DOS).
func (ix *Index) Lookup(path string) *Entry {
	if ix == nil {
		return nil
	}
	return ix.byPath[strings.ToLower(path)]
}

// LookupInDir busca por carpeta vigilada y nombre relativo (lo que informa
// ReadDirectoryChangesW).
func (ix *Index) LookupInDir(dir, name string) *Entry {
	if ix == nil {
		return nil
	}
	m := ix.byDir[strings.ToLower(filepath.Clean(dir))]
	if m == nil {
		return nil
	}
	return m[strings.ToLower(name)]
}

// Dirs devuelve las carpetas con canarios (para ReadDirectoryChangesW).
func (ix *Index) Dirs() []string {
	if ix == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range ix.byDir {
		for _, e := range m {
			k := strings.ToLower(e.Dir)
			if !seen[k] {
				seen[k] = true
				out = append(out, e.Dir)
			}
			break
		}
	}
	return out
}

// Len devuelve cuántas rutas indexa (incluye alias).
func (ix *Index) Len() int {
	if ix == nil {
		return 0
	}
	return len(ix.byPath)
}

// Guard decide cuándo una operación sobre un canario genera señal:
// enfriamiento por canario y PID, y qué ya se informó (para que los
// respaldos sin PID no repitan lo que vio ETW ni insistan cada minuto con
// un canario tocado que todavía no se pudo redesplegar).
//
// Las operaciones propias no necesitan ventana: ETW descarta el PID del
// agente, los canarios en retiro salen del índice antes de borrarse, y los
// respaldos comparan el hash (un despliegue propio deja el hash esperado).
type Guard struct {
	Cooldown time.Duration

	fired  map[string]time.Time
	cool   map[string]time.Time
	broken map[string]bool
}

// NewGuard crea el guard.
func NewGuard() *Guard {
	return &Guard{
		Cooldown: 10 * time.Second,
		fired:    map[string]time.Time{},
		cool:     map[string]time.Time{},
		broken:   map[string]bool{},
	}
}

func key(p string) string { return strings.ToLower(p) }

// Fire decide si se emite una señal para (path, pid) y la registra.
func (g *Guard) Fire(path string, pid uint32, now time.Time) bool {
	k := key(path)
	ck := k + "|" + strconv.FormatUint(uint64(pid), 10)
	if t, ok := g.cool[ck]; ok && now.Sub(t) < g.Cooldown {
		return false
	}
	g.cool[ck] = now
	g.fired[k] = now
	g.broken[k] = true
	return true
}

// RecentlyFired informa si ya se emitió una señal para path dentro de d.
func (g *Guard) RecentlyFired(path string, now time.Time, d time.Duration) bool {
	t, ok := g.fired[key(path)]
	return ok && now.Sub(t) < d
}

// Broken informa si el canario está tocado y todavía no se redesplegó (el
// chequeo de hash no repite la señal cada minuto).
func (g *Guard) Broken(path string) bool { return g.broken[key(path)] }

// MarkBroken registra un canario tocado sin emitir.
func (g *Guard) MarkBroken(path string) { g.broken[key(path)] = true }

// Restored registra que el canario volvió a su contenido original.
func (g *Guard) Restored(path string) { delete(g.broken, key(path)) }

// GC descarta registros viejos.
func (g *Guard) GC(now time.Time) {
	for k, t := range g.cool {
		if now.Sub(t) > g.Cooldown {
			delete(g.cool, k)
		}
	}
	for k, t := range g.fired {
		if now.Sub(t) > time.Hour {
			delete(g.fired, k)
		}
	}
}
