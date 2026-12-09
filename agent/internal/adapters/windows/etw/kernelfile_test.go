//go:build windows

package etw

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

// fixture builds the UserData of a synthetic event the way the provider
// manifest lays it out (little endian, pointers 8 bytes on 64-bit).
type fixture struct{ bytes.Buffer }

func (f *fixture) u32(v uint32) *fixture { _ = binary.Write(f, binary.LittleEndian, v); return f }
func (f *fixture) u64(v uint64) *fixture { _ = binary.Write(f, binary.LittleEndian, v); return f }
func (f *fixture) ptr(v uint64) *fixture { return f.u64(v) }
func (f *fixture) wstr(s string) *fixture {
	for _, u := range append(utf16.Encode([]rune(s)), 0) {
		_ = binary.Write(f, binary.LittleEndian, u)
	}
	return f
}
func (f *fixture) astr(s string) *fixture { f.WriteString(s); f.WriteByte(0); return f }

var t0 = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func fileRec(id uint16, pid uint32, data []byte) Record {
	return Record{Provider: KernelFileGUID, ID: id, PID: pid, TID: 77, Time: t0, Is64: true, UserData: data}
}

func createData(obj uint64, opts uint32, name string) []byte {
	return new(fixture).ptr(1).ptr(2).ptr(obj).u32(opts).u32(0x80).u32(7).wstr(name).Bytes()
}

func TestFileParserCreateNewFile(t *testing.T) {
	p := NewFileParser()
	ev, ok := p.Parse(fileRec(30, 4321, createData(0xA1, 2<<24, `\Device\HarddiskVolume3\Users\a\doc.docx`)))
	if !ok {
		t.Fatal("create not parsed")
	}
	if ev.Op != FileCreate || ev.PID != 4321 || ev.Path != `\Device\HarddiskVolume3\Users\a\doc.docx` || !ev.At.Equal(t0) {
		t.Fatalf("event = %+v", ev)
	}
}

func TestFileParserWriteResolvesPathFromEarlierCreate(t *testing.T) {
	p := NewFileParser()
	// Plain open (not a creation): no event, but the object is remembered.
	if _, ok := p.Parse(fileRec(12, 10, createData(0xBEEF, 1<<24, `\Device\HarddiskVolume3\data\x.txt`))); ok {
		t.Fatal("a plain open must not emit an event")
	}
	write := new(fixture).u64(0).ptr(1).ptr(2).ptr(0xBEEF).ptr(0xCAFE).u32(4096).u32(0).Bytes()
	ev, ok := p.Parse(fileRec(16, 10, write))
	if !ok || ev.Op != FileWrite || ev.Path != `\Device\HarddiskVolume3\data\x.txt` || ev.PID != 10 {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

func TestFileParserWriteResolvesPathFromFileKeyViaNameCreate(t *testing.T) {
	p := NewFileParser()
	p.Parse(fileRec(10, 4, new(fixture).ptr(0xCAFE).wstr(`\Device\HarddiskVolume3\k.bin`).Bytes()))
	write := new(fixture).u64(0).ptr(1).ptr(2).ptr(0x9999).ptr(0xCAFE).u32(1).u32(0).Bytes()
	ev, ok := p.Parse(fileRec(16, 11, write))
	if !ok || ev.Path != `\Device\HarddiskVolume3\k.bin` {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

func TestFileParserWriteWithUnknownPathStillEmitsWithoutPath(t *testing.T) {
	p := NewFileParser()
	write := new(fixture).u64(0).ptr(1).ptr(2).ptr(0x1).ptr(0x2).u32(1).u32(0).Bytes()
	ev, ok := p.Parse(fileRec(16, 11, write))
	if !ok || ev.Op != FileWrite || ev.Path != "" {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

func pathData(obj, key uint64, path string) []byte {
	return new(fixture).ptr(1).ptr(2).ptr(obj).ptr(key).ptr(0).u32(10).wstr(path).Bytes()
}

func TestFileParserDeletePath(t *testing.T) {
	p := NewFileParser()
	ev, ok := p.Parse(fileRec(26, 5, pathData(0x1, 0x2, `\Device\HarddiskVolume3\gone.txt`)))
	if !ok || ev.Op != FileDelete || ev.Path != `\Device\HarddiskVolume3\gone.txt` {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

func TestFileParserRenamePathCarriesOldAndNewName(t *testing.T) {
	p := NewFileParser()
	p.Parse(fileRec(12, 5, createData(0x77, 1<<24, `\Device\HarddiskVolume3\a\report.docx`)))
	ev, ok := p.Parse(fileRec(27, 5, pathData(0x77, 0x88, `\Device\HarddiskVolume3\a\report.docx.locked`)))
	if !ok || ev.Op != FileRename {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
	if ev.Path != `\Device\HarddiskVolume3\a\report.docx.locked` || ev.OldPath != `\Device\HarddiskVolume3\a\report.docx` {
		t.Fatalf("paths = %q <- %q", ev.Path, ev.OldPath)
	}
	// The object now answers to the new name for later writes.
	write := new(fixture).u64(0).ptr(1).ptr(2).ptr(0x77).ptr(0x88).u32(1).u32(0).Bytes()
	w, _ := p.Parse(fileRec(16, 5, write))
	if w.Path != ev.Path {
		t.Fatalf("write after rename resolves %q", w.Path)
	}
}

func TestFileParserIgnoresOtherProvidersAndIrrelevantIDs(t *testing.T) {
	p := NewFileParser()
	r := fileRec(30, 1, createData(1, 0, "x"))
	r.Provider = KernelProcessGUID
	if _, ok := p.Parse(r); ok {
		t.Error("foreign provider parsed")
	}
	if _, ok := p.Parse(fileRec(15, 1, nil)); ok { // Read
		t.Error("read must not produce an event")
	}
}

func TestFileParserSurvivesTruncatedAndGarbageData(t *testing.T) {
	p := NewFileParser()
	for _, id := range []uint16{10, 12, 16, 26, 27, 30} {
		for n := 0; n < 40; n++ {
			data := bytes.Repeat([]byte{0xFF}, n)
			p.Parse(fileRec(id, 1, data)) // must not panic
		}
	}
}

func TestFileParser32BitPointers(t *testing.T) {
	p := NewFileParser()
	data := new(fixture)
	data.u32(1).u32(2).u32(3).u32(2 << 24).u32(0x80).u32(7).wstr(`\Device\HarddiskVolume2\w32.txt`)
	r := fileRec(30, 9, data.Bytes())
	r.Is64 = false
	ev, ok := p.Parse(r)
	if !ok || ev.Path != `\Device\HarddiskVolume2\w32.txt` {
		t.Fatalf("event = %+v ok=%v", ev, ok)
	}
}

func TestFileParserBoundsItsMaps(t *testing.T) {
	p := NewFileParser()
	for i := 0; i < maxTrackedObjects*3; i++ {
		p.Parse(fileRec(12, 1, createData(uint64(i+1), 1<<24, `\Device\X\f`)))
	}
	if p.byObject.len() > maxTrackedObjects {
		t.Fatalf("tracked %d objects, cap %d", p.byObject.len(), maxTrackedObjects)
	}
}

func TestToDOSPath(t *testing.T) {
	vols := map[string]string{`\Device\HarddiskVolume3`: `C:`, `\Device\HarddiskVolume12`: `D:`}
	cases := map[string]string{
		`\Device\HarddiskVolume3\Users\a.txt`: `C:\Users\a.txt`,
		`\Device\HarddiskVolume12\x`:          `D:\x`,
		`\Device\HarddiskVolume33\x`:          `\Device\HarddiskVolume33\x`, // prefix must not match a longer volume number
		`\Device\Mup\srv\share\f.txt`:         `\Device\Mup\srv\share\f.txt`,
		``:                                    ``,
	}
	for in, want := range cases {
		if got := toDOSPath(in, vols); got != want {
			t.Errorf("toDOSPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRecordFromRawCopiesUserDataAndHeader(t *testing.T) {
	payload := []byte{1, 2, 3, 4}
	raw := eventRecord{}
	raw.Header.ProviderID = KernelFileGUID
	raw.Header.Descriptor.ID = 30
	raw.Header.Descriptor.Version = 1
	raw.Header.Descriptor.Keyword = 0x8000000000001000
	raw.Header.ProcessID = 99
	raw.Header.ThreadID = 100
	raw.Header.Flags = headerFlag64Bit
	raw.Header.TimeStamp = filetimeToUnix100ns(t0)
	raw.UserDataLength = uint16(len(payload))
	raw.UserData = unsafe.Pointer(&payload[0])

	rec := recordFromRaw(&raw)
	payload[0] = 0xEE // ETW reuses its buffer after the callback
	if rec.ID != 30 || rec.PID != 99 || rec.TID != 100 || !rec.Is64 || rec.Provider != KernelFileGUID {
		t.Fatalf("record = %+v", rec)
	}
	if !rec.Time.Equal(t0) {
		t.Fatalf("time = %v", rec.Time)
	}
	if rec.UserData[0] != 1 {
		t.Fatal("UserData was not copied")
	}
}

func filetimeToUnix100ns(t time.Time) int64 {
	return t.UnixNano()/100 + filetimeToUnixEpoch100ns
}
