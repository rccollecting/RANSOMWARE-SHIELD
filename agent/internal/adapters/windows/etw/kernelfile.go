//go:build windows

package etw

import (
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// KernelFileGUID is Microsoft-Windows-Kernel-File.
//
// Verified on this machine (logman query providers "Microsoft-Windows-Kernel-File"
// and wevtutil gp Microsoft-Windows-Kernel-File /ge:true /gm:true):
//
//	GUID {EDD08927-9CC4-4E65-B970-C2560FB5C289}
//	keywords: 0x10 FILENAME, 0x20 FILEIO, 0x40 OP_END, 0x80 CREATE, 0x100 READ,
//	          0x200 WRITE, 0x400 DELETE_PATH, 0x800 RENAME_SETLINK_PATH,
//	          0x1000 CREATE_NEW_FILE
//	event ids (task names): 10 NameCreate, 11 NameDelete, 12 Create, 13 Cleanup,
//	          14 Close, 15 Read, 16 Write, 17 SetInformation, 18 SetDelete,
//	          19 Rename, 26 DeletePath, 27 RenamePath, 28 SetLinkPath,
//	          30 CreateNewFile (and others unused here)
//	event keywords: 12 -> 0xA0, 16 -> 0x220, 26 -> 0x400, 27/28 -> 0x800,
//	          30 -> 0x1000, 10/11 -> 0x10
//
// NOT verifiable from the manifest dump (it lists no payload templates): the
// payload layouts below come from the public provider schema and are pinned by
// the synthetic fixtures in kernelfile_test.go. Confirm them with the real
// session test (agent windows integration job) before relying on them.
var KernelFileGUID = windows.GUID{Data1: 0xEDD08927, Data2: 0x9CC4, Data3: 0x4E65, Data4: [8]byte{0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}}

// Event ids of Microsoft-Windows-Kernel-File consumed here.
const (
	fileEvNameCreate    = 10
	fileEvNameDelete    = 11
	fileEvCreate        = 12
	fileEvWrite         = 16
	fileEvDeletePath    = 26
	fileEvRenamePath    = 27
	fileEvCreateNewFile = 30
)

// Keywords to enable for create/write/rename/delete attribution. CREATE (0x80)
// and FILENAME (0x10) feed the FileObject/FileKey to path maps; they do not
// emit events by themselves. READ (0x100) is deliberately absent.
const FileKeywords uint64 = 0x10 | 0x80 | 0x200 | 0x400 | 0x800 | 0x1000

// maxTrackedObjects bounds each path cache (LRU, see pathCache).
const maxTrackedObjects = 1 << 15

// FileOp is the kind of file activity.
type FileOp uint8

// File operations.
const (
	FileCreate FileOp = iota + 1
	FileWrite
	FileRename
	FileDelete
)

// FileEvent is one file activity with its attributed process. Paths are NT
// device paths unless converted with ToDOS.
type FileEvent struct {
	Op      FileOp
	PID     uint32
	TID     uint32
	At      time.Time
	Path    string // for FileRename, the new name
	OldPath string // for FileRename, the previous name when known
}

// FileParser turns Kernel-File records into FileEvent. Write events carry no
// path, so it remembers FileObject and FileKey names from Create/NameCreate in
// bounded LRU caches. Eviction pressure is visible through Evictions and the
// pressure handler, because an attacker could flood creates to push mappings
// out and make later writes arrive without a path (sensor degradation).
// It is not safe for concurrent use; call it from the session handler.
type FileParser struct {
	byObject *pathCache
	byKey    *pathCache

	pressure     func(totalEvictions uint64)
	pressureStep uint64
	nextPressure uint64
}

// NewFileParser returns an empty parser.
func NewFileParser() *FileParser { return newFileParserCap(maxTrackedObjects) }

// NewFileParserWithCapacity returns a parser whose path caches hold capacity
// entries each, for tests and tuning.
func NewFileParserWithCapacity(capacity int) *FileParser { return newFileParserCap(capacity) }

func newFileParserCap(capacity int) *FileParser {
	p := &FileParser{byObject: newPathCache(capacity), byKey: newPathCache(capacity)}
	p.pressureStep = uint64(max(capacity/2, 1))
	p.nextPressure = p.pressureStep
	return p
}

// Evictions is the total number of path mappings evicted so far.
func (p *FileParser) Evictions() uint64 { return p.byObject.evictions + p.byKey.evictions }

// SetPressureHandler registers fn, called with the cumulative eviction count
// each time it crosses another half of the cache capacity. A sustained stream
// of calls means mappings are being lost faster than they are used: the
// owner should report the file sensor as degraded.
func (p *FileParser) SetPressureHandler(fn func(totalEvictions uint64)) { p.pressure = fn }

func (p *FileParser) remember(c *pathCache, k uint64, v string) {
	if k == 0 || v == "" {
		return
	}
	if c.put(k, v) {
		for p.Evictions() >= p.nextPressure {
			if p.pressure != nil {
				p.pressure(p.nextPressure)
			}
			p.nextPressure += p.pressureStep
		}
	}
}

func (p *FileParser) lookup(obj, key uint64) string {
	if s, ok := p.byObject.get(obj); ok {
		return s
	}
	s, _ := p.byKey.get(key)
	return s
}

// Parse returns the event for r, or false when r is not a create, write,
// rename or delete (or is malformed).
func (p *FileParser) Parse(r Record) (FileEvent, bool) {
	if r.Provider != KernelFileGUID {
		return FileEvent{}, false
	}
	ev := FileEvent{PID: r.PID, TID: r.TID, At: r.Time}
	rd := newReader(r)
	switch r.ID {
	case fileEvNameCreate, fileEvNameDelete:
		key := rd.pointer()
		name := rd.wstring()
		if !rd.bad && r.ID == fileEvNameCreate {
			p.remember(p.byKey, key, name)
		}
		return FileEvent{}, false

	case fileEvCreate, fileEvCreateNewFile:
		// Irp, ThreadId, FileObject, CreateOptions, CreateAttributes, ShareAccess, FileName
		rd.skipPointers(2)
		obj := rd.pointer()
		rd.u32()
		rd.u32()
		rd.u32()
		name := rd.wstring()
		if rd.bad {
			return FileEvent{}, false
		}
		p.remember(p.byObject, obj, name)
		if r.ID == fileEvCreate {
			return FileEvent{}, false // opens are far too frequent; creation is event 30
		}
		ev.Op, ev.Path = FileCreate, name
		return ev, true

	case fileEvWrite:
		// Offset, Irp, ThreadId, FileObject, FileKey, IoSize, IoFlags
		rd.u64()
		rd.skipPointers(2)
		obj := rd.pointer()
		key := rd.pointer()
		rd.u32()
		rd.u32()
		if rd.bad {
			return FileEvent{}, false
		}
		ev.Op, ev.Path = FileWrite, p.lookup(obj, key)
		return ev, true

	case fileEvDeletePath, fileEvRenamePath:
		// Irp, ThreadId, FileObject, FileKey, ExtraInformation, InfoClass, FilePath
		rd.skipPointers(2)
		obj := rd.pointer()
		key := rd.pointer()
		rd.skipPointers(1)
		rd.u32()
		path := rd.wstring()
		if rd.bad {
			return FileEvent{}, false
		}
		ev.Path = path
		if r.ID == fileEvDeletePath {
			ev.Op = FileDelete
			return ev, true
		}
		ev.Op, ev.OldPath = FileRename, p.lookup(obj, key)
		p.remember(p.byObject, obj, path)
		p.remember(p.byKey, key, path)
		return ev, true
	}
	return FileEvent{}, false
}

// toDOSPath rewrites \Device\HarddiskVolumeN\x to C:\x using vols (NT device
// name to drive). Paths on unknown devices (UNC via \Device\Mup) are unchanged.
func toDOSPath(p string, vols map[string]string) string {
	for dev, drive := range vols {
		if len(p) > len(dev) && strings.EqualFold(p[:len(dev)], dev) && p[len(dev)] == '\\' {
			return drive + p[len(dev):]
		}
	}
	return p
}

// ToDOS converts an NT device path using the current drive map.
func (m VolumeMap) ToDOS(p string) string { return toDOSPath(p, m) }

// VolumeMap maps NT device names to drive letters ("\Device\HarddiskVolume3" to "C:").
type VolumeMap map[string]string

var procQueryDosDevice = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryDosDeviceW")

// LoadVolumeMap reads the current drive letter mapping. Call again when
// volumes are mounted.
func LoadVolumeMap() VolumeMap {
	m := VolumeMap{}
	buf := make([]uint16, 512)
	for l := 'A'; l <= 'Z'; l++ {
		drive := string(l) + ":"
		name, err := windows.UTF16PtrFromString(drive)
		if err != nil {
			continue
		}
		n, _, _ := procQueryDosDevice.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if n == 0 {
			continue
		}
		m[windows.UTF16ToString(buf)] = drive
	}
	return m
}
