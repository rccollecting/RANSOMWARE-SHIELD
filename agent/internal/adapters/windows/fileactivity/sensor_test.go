//go:build windows

package fileactivity

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
	"unicode/utf16"

	"ransomware-shield/agent/internal/adapters/windows/etw"
	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

var t0 = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

var vols = etw.VolumeMap{`\Device\HarddiskVolume3`: `C:`}

func TestToObservationMapsOperationsAndConvertsPaths(t *testing.T) {
	ev := etw.FileEvent{
		Op: etw.FileRename, PID: 44, At: t0,
		Path:    `\Device\HarddiskVolume3\Users\a\x.docx.locked`,
		OldPath: `\Device\HarddiskVolume3\Users\a\x.docx`,
	}
	o := toObservation(ev, vols)
	if o.PID != 44 || o.Op != app.FileRename || o.Path != `C:\Users\a\x.docx.locked` || o.OldPath != `C:\Users\a\x.docx` || !o.At.Equal(t0) {
		t.Fatalf("observation = %+v", o)
	}
	w := toObservation(etw.FileEvent{Op: etw.FileWrite, PID: 1}, vols)
	if w.Path != "" {
		t.Fatalf("unresolved write path = %q", w.Path)
	}
}

func TestSensorEmitsMassModificationFromEtwEvents(t *testing.T) {
	var got []domain.Signal
	s := New(vols, func(sig domain.Signal) { got = append(got, sig) })
	for i := 0; i < 200; i++ {
		s.HandleEvent(etw.FileEvent{
			Op: etw.FileWrite, PID: 1234, At: t0.Add(time.Duration(i) * 10 * time.Millisecond),
			Path: fmt.Sprintf(`\Device\HarddiskVolume3\Users\a\d%d\f.docx`, i%5),
		})
	}
	if len(got) != 1 || got[0].Type != domain.MassFileModification || got[0].PID != 1234 {
		t.Fatalf("signals = %+v", got)
	}
	if got[0].Evidence["operations"] != "200" || got[0].Evidence["folders"] != "5" {
		t.Fatalf("evidence = %v", got[0].Evidence)
	}
}

func TestSensorQuietBelowThresholdAndAfterProcessEnded(t *testing.T) {
	var got []domain.Signal
	s := New(vols, func(sig domain.Signal) { got = append(got, sig) })
	feed := func(from, n int) {
		for i := from; i < from+n; i++ {
			s.HandleEvent(etw.FileEvent{
				Op: etw.FileWrite, PID: 9, At: t0.Add(time.Duration(i) * 10 * time.Millisecond),
				Path: fmt.Sprintf(`\Device\HarddiskVolume3\d%d\f`, i%5),
			})
		}
	}
	feed(0, 150)
	s.ProcessEnded(9) // PID reuse must not inherit the previous owner's counters
	feed(150, 150)
	if len(got) != 0 {
		t.Fatalf("signals = %+v", got)
	}
}

func TestSensorEmitsSensorDegradedUnderEvictionPressure(t *testing.T) {
	var got []domain.Signal
	s := newWithCap(vols, func(sig domain.Signal) { got = append(got, sig) }, 8)
	for i := 0; i < 8+8; i++ {
		s.parser.Parse(createRecord(uint64(i + 1)))
	}
	if len(got) == 0 {
		t.Fatal("no sensor_degraded under eviction pressure")
	}
	for _, g := range got {
		if g.Type != domain.SensorDegraded || g.Evidence["evictions"] == "" {
			t.Fatalf("signal = %+v", g)
		}
	}
	// Below capacity nothing is reported.
	var quiet []domain.Signal
	q := newWithCap(vols, func(sig domain.Signal) { quiet = append(quiet, sig) }, 8)
	for i := 0; i < 8; i++ {
		q.parser.Parse(createRecord(uint64(i + 1)))
	}
	if len(quiet) != 0 {
		t.Fatalf("signals = %+v", quiet)
	}
}

// createRecord is a synthetic Kernel-File Create event (id 12, 64-bit) that
// registers a FileObject to path mapping in the parser.
func createRecord(obj uint64) etw.Record {
	var b bytes.Buffer
	for _, v := range []uint64{1, 2, obj} {
		_ = binary.Write(&b, binary.LittleEndian, v)
	}
	for _, v := range []uint32{1 << 24, 0x80, 7} {
		_ = binary.Write(&b, binary.LittleEndian, v)
	}
	for _, u := range append(utf16.Encode([]rune(`\Device\X`)), 0) {
		_ = binary.Write(&b, binary.LittleEndian, u)
	}
	return etw.Record{Provider: etw.KernelFileGUID, ID: 12, PID: 1, Time: t0, Is64: true, UserData: b.Bytes()}
}
