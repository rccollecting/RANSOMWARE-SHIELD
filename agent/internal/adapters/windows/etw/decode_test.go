package etw

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Esquemas y bytes grabados en Windows Server 2022 (10.0.20348) con una
// sesión real (UserData de 64 bits). Los esquemas son los que devolvió
// TdhGetEventInformation.
var (
	kfCreateSchema = []PropDef{
		{Name: "Irp", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "FileObject", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "IssuingThreadId", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "CreateOptions", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "CreateAttributes", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ShareAccess", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "FileName", InType: InTypeUnicodeString, Count: 1},
	}
	kfWriteSchema = []PropDef{
		{Name: "ByteOffset", InType: InTypeUint64, Count: 1, Length: 8},
		{Name: "Irp", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "FileObject", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "FileKey", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "IssuingThreadId", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "IOSize", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "IOFlags", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ExtraFlags", InType: InTypeUint32, Count: 1, Length: 4},
	}
	kfPathSchema = []PropDef{ // RenamePath (27) y DeletePath (26)
		{Name: "Irp", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "FileObject", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "FileKey", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "ExtraInformation", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "IssuingThreadId", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "InfoClass", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "FilePath", InType: InTypeUnicodeString, Count: 1},
	}
	kfNameSchema = []PropDef{
		{Name: "FileKey", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "FileName", InType: InTypeUnicodeString, Count: 1},
	}
	kpStartSchema = []PropDef{ // Kernel-Process 1 v3
		{Name: "ProcessID", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ProcessSequenceNumber", InType: InTypeUint64, Count: 1, Length: 8},
		{Name: "CreateTime", InType: InTypeFiletime, Count: 1, Length: 8},
		{Name: "ParentProcessID", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ParentProcessSequenceNumber", InType: InTypeUint64, Count: 1, Length: 8},
		{Name: "SessionID", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "Flags", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ProcessTokenElevationType", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ProcessTokenIsElevated", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "MandatoryLabel", InType: InTypeSID, Count: 1},
		{Name: "ImageName", InType: InTypeUnicodeString, Count: 1},
		{Name: "ImageChecksum", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "TimeDateStamp", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "PackageFullName", InType: InTypeUnicodeString, Count: 1},
		{Name: "PackageRelativeAppId", InType: InTypeUnicodeString, Count: 1},
	}
	mofProcessSchema = []PropDef{ // clase Process v4 (system logger)
		{Name: "UniqueProcessKey", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "ProcessId", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ParentId", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "SessionId", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "ExitStatus", InType: InTypeInt32, Count: 1, Length: 4},
		{Name: "DirectoryTableBase", InType: InTypePointer, Count: 1, Length: 8},
		{Name: "Flags", InType: InTypeUint32, Count: 1, Length: 4},
		{Name: "UserSID", InType: InTypeWbemSID, Count: 1},
		{Name: "ImageFileName", InType: InTypeAnsiString, Count: 1},
		{Name: "CommandLine", InType: InTypeUnicodeString, Count: 1},
		{Name: "PackageFullName", InType: InTypeUnicodeString, Count: 1},
		{Name: "ApplicationId", InType: InTypeUnicodeString, Count: 1},
	}
)

const (
	// Create de probe.docx abierto con ruta corta (ADMINI~1): Create trae la
	// ruta tal como la pidió el proceso.
	hexCreate  = "a81cc1aa8f92ffffe06afaab8f92ffff100700006000000380000000030000005c004400650076006900630065005c0048006100720064006400690073006b0056006f006c0075006d00650033005c00550073006500720073005c00410044004d0049004e0049007e0031005c0041007000700044006100740061005c004c006f00630061006c005c00540065006d0070005c0054006500730074004500780070006c006f007200650032003700360033003000340036003800340038005c003000300031005c00700072006f00620065002e0064006f00630078000000"
	hexWrite   = "0000000000000000880c0fae8f92ffffc067faab8f92ffff70c1551581ddffff1007000003000000000a060000000000"
	hexRename  = "881c59b48f92ffffc067faab8f92ffff70c1551581ddffff0000000000000000100700000a0000005c004400650076006900630065005c0048006100720064006400690073006b0056006f006c0075006d00650033005c00550073006500720073005c00410064006d0069006e006900730074007200610074006f0072005c0041007000700044006100740061005c004c006f00630061006c005c00540065006d0070005c0054006500730074004500780070006c006f007200650032003700360033003000340036003800340038005c003000300031005c00700072006f00620065002e0064006f00630078002e006c006f0063006b00650064000000"
	hexDelete  = "881c59b48f92ffff405bfaab8f92ffff70c1551581ddffff000000000000000010070000400000005c004400650076006900630065005c0048006100720064006400690073006b0056006f006c0075006d00650033005c00550073006500720073005c00410064006d0069006e006900730074007200610074006f0072005c0041007000700044006100740061005c004c006f00630061006c005c00540065006d0070005c0054006500730074004500780070006c006f007200650032003700360033003000340036003800340038005c003000300031005c00700072006f00620065002e0064006f00630078002e006c006f0063006b00650064000000"
	hexNewTxt  = "881c59b48f92ffff0055faab8f92ffff100700006000000380000000030000005c004400650076006900630065005c0048006100720064006400690073006b0056006f006c0075006d00650033005c00550073006500720073005c00410064006d0069006e006900730074007200610074006f0072005c0041007000700044006100740061005c004c006f00630061006c005c00540065006d0070005c0054006500730074004500780070006c006f007200650032003700360033003000340036003800340038005c003000300031005c0052004500410044004d0045005f0044004500430052005900500054002e007400780074000000"
	hexName    = "70c1551581ddffff5c004400650076006900630065005c0048006100720064006400690073006b0056006f006c0075006d00650033005c00550073006500720073005c00410064006d0069006e006900730074007200610074006f0072005c0041007000700044006100740061005c004c006f00630061006c005c00540065006d0070005c0054006500730074004500780070006c006f007200650032003700360033003000340036003800340038005c003000300031005c00700072006f00620065002e0064006f00630078000000"
	hexKPStart = "9c1e00007409000000000000dfc90113d987dd01681e00007309000000000000020000000000000001000000010000000101000000000010003000005c004400650076006900630065005c0048006100720064006400690073006b0056006f006c0075006d00650033005c00570069006e0064006f00770073005c00530079007300740065006d00330032005c00770068006f0061006d0069002e0065007800650000009b72010025b61aa600000000"
	// MOF Process/Start de cmd.exe; el SID de usuario se reemplazó por
	// S-1-5-21-1-2-3-500 para no dejar el SID real del laboratorio.
	hexMOFStart = "804345b48f92ffff10230000081f0000020000000301000000b00e99010000000000000020f15d1d81ddffff0000000000000000010500000000000515000000010000000200000003000000f4010000636d642e6578650063006d0064002e0065007800650020002f00630020002200770068006f0061006d00690020002f00750073006500720020003e0020006e0075006c002200000000000000"
)

const sampleDir = `\Device\HarddiskVolume3\Users\Administrator\AppData\Local\Temp\TestExplore2763046848\001\`

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDecodeKernelFileRecorded(t *testing.T) {
	cases := []struct {
		name   string
		id     uint16
		schema []PropDef
		hex    string
		check  func(t *testing.T, r KernelFileRecord)
	}{
		{"create", KFCreate, kfCreateSchema, hexCreate, func(t *testing.T, r KernelFileRecord) {
			if r.FileObject != 0xffff928fabfa6ae0 {
				t.Errorf("FileObject = %x", r.FileObject)
			}
			if disp := r.CreateOptions >> 24; disp != FileOpenIf {
				t.Errorf("disposición = %d, quiero FILE_OPEN_IF", disp)
			}
			if !strings.HasSuffix(r.Name, `\ADMINI~1\AppData\Local\Temp\TestExplore2763046848\001\probe.docx`) {
				t.Errorf("FileName = %q", r.Name)
			}
		}},
		{"write", KFWrite, kfWriteSchema, hexWrite, func(t *testing.T, r KernelFileRecord) {
			if r.FileObject != 0xffff928fabfa67c0 || r.FileKey != 0xffffdd811555c170 {
				t.Errorf("FileObject = %x FileKey = %x", r.FileObject, r.FileKey)
			}
			if r.IOFlags&irpPagingIO != 0 {
				t.Errorf("IOFlags = %x no debería ser paginada", r.IOFlags)
			}
		}},
		{"rename", KFRenamePath, kfPathSchema, hexRename, func(t *testing.T, r KernelFileRecord) {
			if r.Name != sampleDir+"probe.docx.locked" {
				t.Errorf("FilePath = %q", r.Name)
			}
		}},
		{"delete", KFDeletePath, kfPathSchema, hexDelete, func(t *testing.T, r KernelFileRecord) {
			if r.Name != sampleDir+"probe.docx.locked" {
				t.Errorf("FilePath = %q", r.Name)
			}
		}},
		{"create_new", KFCreateNewFile, kfCreateSchema, hexNewTxt, func(t *testing.T, r KernelFileRecord) {
			if r.Name != sampleDir+"README_DECRYPT.txt" {
				t.Errorf("FileName = %q", r.Name)
			}
		}},
		{"name_create", KFNameCreate, kfNameSchema, hexName, func(t *testing.T, r KernelFileRecord) {
			if r.FileKey != 0xffffdd811555c170 || r.Name != sampleDir+"probe.docx" {
				t.Errorf("FileKey = %x Name = %q", r.FileKey, r.Name)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, ok := DecodeKernelFile(c.id, NewLayout(c.schema), 8, mustHex(t, c.hex), true)
			if !ok {
				t.Fatal("no decodificó")
			}
			c.check(t, r)
		})
	}
}

func TestDecodeProcessRecorded(t *testing.T) {
	r, ok := DecodeKernelProcess(KPProcessStart, NewLayout(kpStartSchema), 8, mustHex(t, hexKPStart))
	if !ok {
		t.Fatal("no decodificó Kernel-Process")
	}
	if r.PID != 0x1e9c || r.PPID != 0x1e68 || !r.Start {
		t.Errorf("PID=%d PPID=%d start=%v", r.PID, r.PPID, r.Start)
	}
	if r.Image != `\Device\HarddiskVolume3\Windows\System32\whoami.exe` {
		t.Errorf("Image = %q", r.Image)
	}
	if r.CreateTime.Year() != 2026 {
		t.Errorf("CreateTime = %v", r.CreateTime)
	}

	m, ok := DecodeMOFProcess(MOFProcessStart, NewLayout(mofProcessSchema), 8, mustHex(t, hexMOFStart))
	if !ok {
		t.Fatal("no decodificó MOF")
	}
	if m.PID != 0x2310 || m.PPID != 0x1f08 || m.Image != "cmd.exe" {
		t.Errorf("PID=%x PPID=%x Image=%q", m.PID, m.PPID, m.Image)
	}
	if m.CmdLine != `cmd.exe /c "whoami /user > nul"` {
		t.Errorf("CmdLine = %q", m.CmdLine)
	}
	if _, ok := DecodeMOFProcess(MOFProcessDCEnd, NewLayout(mofProcessSchema), 8, mustHex(t, hexMOFStart)); ok {
		t.Error("DCEnd no debería decodificarse como inicio")
	}
}

func TestSplitStopsOnUnknownType(t *testing.T) {
	l := NewLayout([]PropDef{
		{Name: "A", InType: InTypeUint32, Count: 1},
		{Name: "B", InType: 999, Count: 1},
		{Name: "C", InType: InTypeUint32, Count: 1},
	})
	var raw [MaxProps][]byte
	n := l.Split([]byte{1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0}, 8, -1, &raw)
	if n != 1 || U32(raw[0]) != 1 {
		t.Fatalf("n=%d", n)
	}
}

func TestSplitParamLength(t *testing.T) {
	l := NewLayout([]PropDef{
		{Name: "Len", InType: InTypeUint16, Count: 1},
		{Name: "Blob", InType: InTypeBinary, Flags: PropParamLength, Count: 1, Length: 0},
		{Name: "Tail", InType: InTypeUint32, Count: 1},
	})
	data := []byte{3, 0, 0xaa, 0xbb, 0xcc, 7, 0, 0, 0}
	var raw [MaxProps][]byte
	if n := l.Split(data, 8, -1, &raw); n != 3 {
		t.Fatalf("n=%d", n)
	}
	if len(raw[1]) != 3 || U32(raw[2]) != 7 {
		t.Fatalf("blob=%x tail=%x", raw[1], raw[2])
	}
}

func TestUTF16NonASCII(t *testing.T) {
	// "Año\x00"
	b := []byte{'A', 0, 0xf1, 0, 'o', 0, 0, 0}
	if s := UTF16(b); s != "Año" {
		t.Fatalf("UTF16 = %q", s)
	}
	if s := UTF16([]byte{'a', 0, 'b', 0}); s != "ab" {
		t.Fatalf("UTF16 sin terminador = %q", s)
	}
}

// Flujo real grabado: abrir con ruta corta, NameCreate con la ruta larga,
// escribir, renombrar a .locked y borrar.
func TestFileTrackerRecordedFlow(t *testing.T) {
	tr := NewFileTracker(0, 0)
	ts := time.Unix(1700000000, 0)
	dec := func(id uint16, schema []PropDef, h string) KernelFileRecord {
		r, ok := DecodeKernelFile(id, NewLayout(schema), 8, mustHex(t, h), id != KFWrite)
		if !ok {
			t.Fatalf("decode %d", id)
		}
		return r
	}
	if _, emit := tr.Handle(100, ts, dec(KFNameCreate, kfNameSchema, hexName)); emit {
		t.Fatal("NameCreate no se reporta")
	}
	create := dec(KFCreate, kfCreateSchema, hexCreate)
	create.FileObject = 0xffff928fabfa67c0 // el FileObject de la escritura grabada
	if _, emit := tr.Handle(100, ts, create); emit {
		t.Fatal("una apertura OPEN_IF no se reporta")
	}
	ev, emit := tr.Handle(100, ts, dec(KFWrite, kfWriteSchema, hexWrite))
	if !emit || ev.Op != OpWrite || ev.Path != sampleDir+"probe.docx" {
		t.Fatalf("write: emit=%v ev=%+v (quiero la ruta larga normalizada)", emit, ev)
	}
	if _, emit := tr.Handle(100, ts, dec(KFWrite, kfWriteSchema, hexWrite)); emit {
		t.Fatal("la segunda escritura del mismo FileObject no se reporta")
	}
	ev, emit = tr.Handle(100, ts, dec(KFRenamePath, kfPathSchema, hexRename))
	if !emit || ev.Op != OpRename || ev.Path != sampleDir+"probe.docx" || ev.NewPath != sampleDir+"probe.docx.locked" {
		t.Fatalf("rename: %+v", ev)
	}
	ev, emit = tr.Handle(100, ts, dec(KFDeletePath, kfPathSchema, hexDelete))
	if !emit || ev.Op != OpDelete || ev.Path != sampleDir+"probe.docx.locked" {
		t.Fatalf("delete: %+v", ev)
	}
	ev, emit = tr.Handle(100, ts, dec(KFCreateNewFile, kfCreateSchema, hexNewTxt))
	if !emit || ev.Op != OpCreateNew || !strings.HasSuffix(ev.Path, "README_DECRYPT.txt") {
		t.Fatalf("create_new: %+v", ev)
	}
}

func TestFileTrackerRules(t *testing.T) {
	ts := time.Unix(1700000000, 0)
	tr := NewFileTracker(4, 4)
	tr.IgnorePID = 42
	// Escritura paginada: nunca se reporta.
	tr.Handle(7, ts, KernelFileRecord{ID: KFCreate, FileObject: 1, Name: `\Device\V\a.txt`, CreateOptions: FileOpen << 24})
	if _, emit := tr.Handle(4, ts, KernelFileRecord{ID: KFWrite, FileObject: 1, IOFlags: irpPagingIO}); emit {
		t.Fatal("escritura paginada reportada")
	}
	// Apertura que trunca = escritura.
	ev, emit := tr.Handle(7, ts, KernelFileRecord{ID: KFCreate, FileObject: 2, Name: `\Device\V\b.txt`, CreateOptions: FileOverwriteIf << 24})
	if !emit || ev.Op != OpWrite {
		t.Fatalf("overwrite: %+v", ev)
	}
	if _, emit := tr.Handle(7, ts, KernelFileRecord{ID: KFWrite, FileObject: 2}); emit {
		t.Fatal("la escritura posterior a un truncado no se repite")
	}
	// DELETE_ON_CLOSE = borrado.
	ev, emit = tr.Handle(7, ts, KernelFileRecord{ID: KFCreate, FileObject: 3, Name: `\Device\V\c.txt`, CreateOptions: FileOpen<<24 | FileDeleteOnClose})
	if !emit || ev.Op != OpDelete {
		t.Fatalf("delete on close: %+v", ev)
	}
	// Directorios no.
	if _, emit := tr.Handle(7, ts, KernelFileRecord{ID: KFCreateNewFile, FileObject: 4, Name: `\Device\V\dir`, CreateOptions: FileCreateDisp<<24 | FileDirectoryFile}); emit {
		t.Fatal("directorio reportado")
	}
	// El propio agente no se reporta pero alimenta los mapas.
	tr.Handle(42, ts, KernelFileRecord{ID: KFCreate, FileObject: 5, Name: `\Device\V\own.txt`, CreateOptions: FileOpen << 24})
	if _, emit := tr.Handle(42, ts, KernelFileRecord{ID: KFWrite, FileObject: 5}); emit {
		t.Fatal("escritura propia reportada")
	}
	// Memoria acotada: con límite 4 por generación nunca pasa de 8.
	for i := 0; i < 100; i++ {
		tr.Handle(7, ts, KernelFileRecord{ID: KFCreate, FileObject: uint64(1000 + i), Name: `\Device\V\x.txt`, CreateOptions: FileOpen << 24})
	}
	if fo, _ := tr.Sizes(); fo > 8 {
		t.Fatalf("FileObjects = %d", fo)
	}
}

func TestDeviceMap(t *testing.T) {
	d := NewDeviceMap(map[string]string{"C:": `\Device\HarddiskVolume3`, "D:": `\Device\HarddiskVolume10`})
	cases := map[string]string{
		`\Device\HarddiskVolume3\Users\x.docx`: `C:\Users\x.docx`,
		`\device\harddiskvolume10\a`:           `D:\a`,
		`\Device\HarddiskVolume1\a`:            `\Device\HarddiskVolume1\a`,
		`\Device\HarddiskVolume3`:              `C:\`,
		`\Device\Mup\srv\share\a.txt`:          `\\srv\share\a.txt`,
		`\??\C:\Windows`:                       `C:\Windows`,
	}
	for in, want := range cases {
		if got := d.ToDOS(in); got != want {
			t.Errorf("ToDOS(%q) = %q, quiero %q", in, got, want)
		}
	}
	if got := d.ToNT(`c:\Users\x.docx`); got != `\Device\HarddiskVolume3\Users\x.docx` {
		t.Errorf("ToNT = %q", got)
	}
	if got := d.ToNT(`\\srv\share\a`); got != `\Device\Mup\srv\share\a` {
		t.Errorf("ToNT UNC = %q", got)
	}
}
