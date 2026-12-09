package etw

import (
	"time"
)

// Proveedores verificados en Windows Server 2022 (10.0.20348) con
// `logman query providers` (ver design §16):
//
//   - Microsoft-Windows-Kernel-File    {EDD08927-9CC4-4E65-B970-C2560FB5C289}
//   - Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
//   - Clase MOF Process del kernel (system logger) {3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}
const (
	KernelFileGUID    = "{EDD08927-9CC4-4E65-B970-C2560FB5C289}"
	KernelProcessGUID = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
	MOFProcessGUID    = "{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}"
)

// Keywords de Kernel-File (logman query providers Microsoft-Windows-Kernel-File).
const (
	KFKeywordFileName      = 0x10
	KFKeywordFileIO        = 0x20
	KFKeywordOpEnd         = 0x40
	KFKeywordCreate        = 0x80
	KFKeywordRead          = 0x100
	KFKeywordWrite         = 0x200
	KFKeywordDeletePath    = 0x400
	KFKeywordRenameSetLink = 0x800
	KFKeywordCreateNewFile = 0x1000
)

// IDs de evento de Kernel-File (wevtutil gp ... /ge: tareas y TDH).
const (
	KFNameCreate    = 10 // FileKey, FileName (ruta normalizada)
	KFNameDelete    = 11 // FileKey, FileName
	KFCreate        = 12 // Irp, FileObject, IssuingThreadId, CreateOptions, CreateAttributes, ShareAccess, FileName (ruta tal como la pidió el proceso)
	KFWrite         = 16 // ByteOffset, Irp, FileObject, FileKey, IssuingThreadId, IOSize, IOFlags, ExtraFlags
	KFDeletePath    = 26 // Irp, FileObject, FileKey, ExtraInformation, IssuingThreadId, InfoClass, FilePath
	KFRenamePath    = 27 // Irp, FileObject, FileKey, ExtraInformation, IssuingThreadId, InfoClass, FilePath (ruta NUEVA)
	KFCreateNewFile = 30 // como Create, solo cuando el archivo se crea
)

// KFEventIDs es el filtro por ID que se le pasa al kernel.
var KFEventIDs = []uint16{KFNameCreate, KFNameDelete, KFCreate, KFWrite, KFDeletePath, KFRenamePath, KFCreateNewFile}

// KFMatchAny son las keywords que habilitamos (sin FILEIO ni READ: leer no
// interesa y FILEIO trae todo).
const KFMatchAny = KFKeywordFileName | KFKeywordCreate | KFKeywordWrite | KFKeywordDeletePath | KFKeywordRenameSetLink | KFKeywordCreateNewFile

// Keywords e IDs de Kernel-Process.
const (
	KPKeywordProcess = 0x10
	KPProcessStart   = 1 // v3: ProcessID, ProcessSequenceNumber, CreateTime, ParentProcessID, ..., ImageName (ruta NT)
	KPProcessStop    = 2 // v2: ProcessID, ..., ImageName (ANSI, solo nombre)
)

// Opcodes de la clase MOF Process (system logger).
const (
	MOFProcessStart   = 1
	MOFProcessEnd     = 2
	MOFProcessDCStart = 3 // rundown al iniciar la sesión
	MOFProcessDCEnd   = 4
)

// CreateOptions: los 8 bits altos son la disposición (NtCreateFile).
const (
	FileSupersede     = 0
	FileOpen          = 1
	FileCreateDisp    = 2
	FileOpenIf        = 3
	FileOverwrite     = 4
	FileOverwriteIf   = 5
	FileDirectoryFile = 0x00000001
	FileDeleteOnClose = 0x00001000
	irpPagingIO       = 0x00000002
	irpSyncPagingIO   = 0x00000040
	irpNoCache        = 0x00000001
)

// KernelFileRecord son los campos que usamos de un evento de Kernel-File.
type KernelFileRecord struct {
	ID            uint16
	FileObject    uint64
	FileKey       uint64
	CreateOptions uint32
	IOFlags       uint32
	Name          string // FileName o FilePath, según el evento
}

// kfIdx cachea los índices de las propiedades de un Layout de Kernel-File.
type kfIdx struct {
	fo, key, opts, ioflags, name, last int
}

func kernelFileIdx(l *Layout) *kfIdx {
	if x, ok := l.Aux.(*kfIdx); ok {
		return x
	}
	x := &kfIdx{
		fo:      l.Index("FileObject"),
		key:     l.Index("FileKey"),
		opts:    l.Index("CreateOptions"),
		ioflags: l.Index("IOFlags"),
		name:    l.Index("FileName"),
	}
	if x.name < 0 {
		x.name = l.Index("FilePath")
	}
	for _, i := range []int{x.fo, x.key, x.opts, x.ioflags, x.name} {
		if i > x.last {
			x.last = i
		}
	}
	l.Aux = x
	return x
}

// DecodeKernelFile decodifica un evento de Kernel-File. wantName=false
// evita convertir el nombre (ahorra memoria en eventos que no lo usan).
func DecodeKernelFile(id uint16, l *Layout, ptrSize int, data []byte, wantName bool) (KernelFileRecord, bool) {
	if l == nil {
		return KernelFileRecord{}, false
	}
	x := kernelFileIdx(l)
	var raw [MaxProps][]byte
	n := l.Split(data, ptrSize, x.last, &raw)
	get := func(i int) []byte {
		if i < 0 || i >= n {
			return nil
		}
		return raw[i]
	}
	rec := KernelFileRecord{
		ID:            id,
		FileObject:    U64(get(x.fo)),
		FileKey:       U64(get(x.key)),
		CreateOptions: U32(get(x.opts)),
		IOFlags:       U32(get(x.ioflags)),
	}
	if wantName {
		rec.Name = UTF16(get(x.name))
	}
	return rec, true
}

// ProcessRecord es un inicio o fin de proceso.
type ProcessRecord struct {
	Start      bool
	Rundown    bool // proceso que ya estaba vivo al iniciar la sesión
	PID        uint32
	PPID       uint32
	Image      string // ruta NT (Kernel-Process) o nombre corto (MOF)
	CmdLine    string // solo en eventos MOF del system logger
	CreateTime time.Time
}

type kpIdx struct {
	pid, ppid, image, ctime, cmd, last int
}

func kernelProcessIdx(l *Layout) *kpIdx {
	if x, ok := l.Aux.(*kpIdx); ok {
		return x
	}
	x := &kpIdx{
		pid:   l.Index("ProcessID"),
		ppid:  l.Index("ParentProcessID"),
		image: l.Index("ImageName"),
		ctime: l.Index("CreateTime"),
		cmd:   l.Index("CommandLine"),
	}
	if x.pid < 0 {
		x.pid = l.Index("ProcessId")
	}
	if x.ppid < 0 {
		x.ppid = l.Index("ParentId")
	}
	if x.image < 0 {
		x.image = l.Index("ImageFileName")
	}
	for _, i := range []int{x.pid, x.ppid, x.image, x.ctime, x.cmd} {
		if i > x.last {
			x.last = i
		}
	}
	l.Aux = x
	return x
}

// DecodeKernelProcess decodifica Kernel-Process 1 (inicio) y 2 (fin).
func DecodeKernelProcess(id uint16, l *Layout, ptrSize int, data []byte) (ProcessRecord, bool) {
	if l == nil || (id != KPProcessStart && id != KPProcessStop) {
		return ProcessRecord{}, false
	}
	return decodeProcess(l, ptrSize, data, id == KPProcessStart, false)
}

// DecodeMOFProcess decodifica la clase MOF Process del system logger.
func DecodeMOFProcess(opcode uint8, l *Layout, ptrSize int, data []byte) (ProcessRecord, bool) {
	if l == nil {
		return ProcessRecord{}, false
	}
	switch opcode {
	case MOFProcessStart:
		return decodeProcess(l, ptrSize, data, true, false)
	case MOFProcessDCStart:
		return decodeProcess(l, ptrSize, data, true, true)
	case MOFProcessEnd:
		return decodeProcess(l, ptrSize, data, false, false)
	}
	return ProcessRecord{}, false
}

func decodeProcess(l *Layout, ptrSize int, data []byte, start, rundown bool) (ProcessRecord, bool) {
	x := kernelProcessIdx(l)
	var raw [MaxProps][]byte
	n := l.Split(data, ptrSize, x.last, &raw)
	get := func(i int) ([]byte, bool) {
		if i < 0 || i >= n {
			return nil, false
		}
		return raw[i], true
	}
	b, ok := get(x.pid)
	if !ok {
		return ProcessRecord{}, false
	}
	rec := ProcessRecord{Start: start, Rundown: rundown, PID: U32(b)}
	if b, ok := get(x.ppid); ok {
		rec.PPID = U32(b)
	}
	if b, ok := get(x.image); ok {
		if x.image < len(l.Props) && l.Props[x.image].InType == InTypeAnsiString {
			rec.Image = Ansi(b)
		} else {
			rec.Image = UTF16(b)
		}
	}
	if b, ok := get(x.cmd); ok {
		rec.CmdLine = UTF16(b)
	}
	if b, ok := get(x.ctime); ok && len(b) == 8 {
		rec.CreateTime = filetimeToTime(U64(b))
	}
	return rec, true
}

// filetimeToTime convierte un FILETIME (100 ns desde 1601) a time.Time.
func filetimeToTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000 // 1601 -> 1970 en unidades de 100 ns
	if ft < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-epochDiff)*100)
}
