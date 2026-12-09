package etw

import "time"

// FileOp es la operación de archivo que reportamos a los sensores.
type FileOp uint8

// Operaciones reportadas. Leer nunca se reporta.
const (
	// OpWrite: primera escritura (no paginada) de un FileObject, o una
	// apertura que trunca (supersede / overwrite).
	OpWrite FileOp = iota + 1
	// OpCreateNew: se creó un archivo nuevo (CreateNewFile).
	OpCreateNew
	// OpRename: Path es la ruta vieja (si se conoce) y NewPath la nueva.
	OpRename
	// OpDelete: borrado (FileDispositionInformation o DELETE_ON_CLOSE).
	OpDelete
)

func (o FileOp) String() string {
	switch o {
	case OpWrite:
		return "write"
	case OpCreateNew:
		return "create_new"
	case OpRename:
		return "rename"
	case OpDelete:
		return "delete"
	}
	return "unknown"
}

// FileEvent es una operación de archivo atribuida a un proceso. Las rutas
// son NT (\Device\HarddiskVolumeN\...) tal como las informa ETW.
type FileEvent struct {
	Op      FileOp
	PID     uint32
	TS      time.Time
	Path    string
	NewPath string
	FileKey uint64
}

// genMap es un mapa acotado de dos generaciones: cuando la actual se llena
// (o pasa maxAge) pasa a ser la anterior y la anterior se descarta. Así la
// memoria queda acotada sin necesitar los eventos Close (que vienen con la
// keyword FILEIO y duplicarían el volumen).
type genMap[V any] struct {
	cur, prev map[uint64]V
	max       int
	maxAge    time.Duration
	rotated   time.Time
}

func newGenMap[V any](max int, maxAge time.Duration) *genMap[V] {
	return &genMap[V]{cur: make(map[uint64]V, 1024), prev: map[uint64]V{}, max: max, maxAge: maxAge}
}

func (g *genMap[V]) get(k uint64) (V, bool) {
	if v, ok := g.cur[k]; ok {
		return v, true
	}
	if v, ok := g.prev[k]; ok {
		return v, true
	}
	var zero V
	return zero, false
}

func (g *genMap[V]) put(k uint64, v V, now time.Time) {
	if g.rotated.IsZero() {
		g.rotated = now
	}
	if len(g.cur) >= g.max || (g.maxAge > 0 && now.Sub(g.rotated) > g.maxAge) {
		g.prev = g.cur
		g.cur = make(map[uint64]V, len(g.prev)/2+16)
		g.rotated = now
	}
	g.cur[k] = v
}

func (g *genMap[V]) del(k uint64) {
	delete(g.cur, k)
	delete(g.prev, k)
}

func (g *genMap[V]) size() int { return len(g.cur) + len(g.prev) }

type foEntry struct {
	path  string
	wrote bool
}

// FileTracker convierte eventos crudos de Kernel-File en FileEvent: resuelve
// la ruta de las escrituras (que solo traen FileObject y FileKey) y reporta
// una sola vez por FileObject. No es seguro para uso concurrente: vive en el
// hilo de ProcessTrace.
type FileTracker struct {
	fo   *genMap[foEntry]
	keys *genMap[string]
	// IgnorePID no se reporta (el propio agente), pero sí alimenta los mapas.
	IgnorePID uint32
}

// NewFileTracker crea el tracker con límites de memoria por generación.
func NewFileTracker(maxFileObjects, maxFileKeys int) *FileTracker {
	if maxFileObjects <= 0 {
		maxFileObjects = 32768
	}
	if maxFileKeys <= 0 {
		maxFileKeys = 65536
	}
	return &FileTracker{
		fo:   newGenMap[foEntry](maxFileObjects, 2*time.Minute),
		keys: newGenMap[string](maxFileKeys, 10*time.Minute),
	}
}

// Sizes informa el tamaño de los mapas (para métricas y tests).
func (t *FileTracker) Sizes() (fileObjects, fileKeys int) { return t.fo.size(), t.keys.size() }

// Handle procesa un registro decodificado. Devuelve el FileEvent a reportar
// si corresponde.
func (t *FileTracker) Handle(pid uint32, ts time.Time, r KernelFileRecord) (FileEvent, bool) {
	switch r.ID {
	case KFNameCreate:
		if r.FileKey != 0 && r.Name != "" {
			t.keys.put(r.FileKey, r.Name, ts)
		}
		return FileEvent{}, false
	case KFNameDelete:
		if v, ok := t.keys.get(r.FileKey); ok && v == r.Name {
			t.keys.del(r.FileKey)
		}
		return FileEvent{}, false
	case KFCreate:
		if r.CreateOptions&FileDirectoryFile != 0 || r.Name == "" {
			return FileEvent{}, false
		}
		disp := r.CreateOptions >> 24
		trunc := disp == FileSupersede || disp == FileOverwrite || disp == FileOverwriteIf
		t.fo.put(r.FileObject, foEntry{path: r.Name, wrote: trunc}, ts)
		if pid == t.IgnorePID {
			return FileEvent{}, false
		}
		if r.CreateOptions&FileDeleteOnClose != 0 {
			return FileEvent{Op: OpDelete, PID: pid, TS: ts, Path: r.Name}, true
		}
		if trunc {
			return FileEvent{Op: OpWrite, PID: pid, TS: ts, Path: r.Name}, true
		}
		return FileEvent{}, false
	case KFCreateNewFile:
		if r.CreateOptions&FileDirectoryFile != 0 || r.Name == "" || pid == t.IgnorePID {
			return FileEvent{}, false
		}
		return FileEvent{Op: OpCreateNew, PID: pid, TS: ts, Path: r.Name}, true
	case KFWrite:
		if r.IOFlags&(irpPagingIO|irpSyncPagingIO) != 0 {
			// Escritura paginada (lazy writer, mapped page writer): corre en
			// System y no es atribuible al proceso que modificó los datos.
			return FileEvent{}, false
		}
		e, foOK := t.fo.get(r.FileObject)
		if foOK && e.wrote {
			return FileEvent{}, false
		}
		path := ""
		if k, ok := t.keys.get(r.FileKey); ok {
			// La ruta normalizada (NameCreate) gana: la de Create es la que
			// tipeó el proceso y puede venir con nombres cortos 8.3.
			path = k
		} else if foOK {
			path = e.path
		}
		if !foOK {
			e = foEntry{path: path}
		}
		e.wrote = true
		t.fo.put(r.FileObject, e, ts)
		if path == "" || pid == t.IgnorePID {
			return FileEvent{}, false
		}
		return FileEvent{Op: OpWrite, PID: pid, TS: ts, Path: path, FileKey: r.FileKey}, true
	case KFRenamePath:
		old := ""
		if k, ok := t.keys.get(r.FileKey); ok {
			old = k
		} else if e, ok := t.fo.get(r.FileObject); ok {
			old = e.path
		}
		if r.Name != "" {
			t.keys.put(r.FileKey, r.Name, ts)
			if e, ok := t.fo.get(r.FileObject); ok {
				e.path = r.Name
				t.fo.put(r.FileObject, e, ts)
			}
		}
		if pid == t.IgnorePID {
			return FileEvent{}, false
		}
		return FileEvent{Op: OpRename, PID: pid, TS: ts, Path: old, NewPath: r.Name, FileKey: r.FileKey}, true
	case KFDeletePath:
		path := r.Name
		if path == "" {
			if k, ok := t.keys.get(r.FileKey); ok {
				path = k
			}
		}
		if pid == t.IgnorePID || path == "" {
			return FileEvent{}, false
		}
		return FileEvent{Op: OpDelete, PID: pid, TS: ts, Path: path, FileKey: r.FileKey}, true
	}
	return FileEvent{}, false
}
