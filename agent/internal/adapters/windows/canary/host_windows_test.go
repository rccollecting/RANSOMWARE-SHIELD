//go:build windows

package canary

import (
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/etw"
)

func TestFromETWTranslatesDevicePathsAndOps(t *testing.T) {
	vm := etw.VolumeMap{`\Device\HarddiskVolume3`: "C:"}
	at := time.Unix(100, 0)
	got, ok := FromETW(etw.FileEvent{Op: etw.FileRename, PID: 42, At: at,
		Path:    `\Device\HarddiskVolume3\Users\a\Documents\x.locked`,
		OldPath: `\Device\HarddiskVolume3\Users\a\Documents\x.docx`}, vm)
	if !ok || got.Op != OpRename || got.PID != 42 || !got.At.Equal(at) ||
		got.Path != `C:\Users\a\Documents\x.locked` || got.OldPath != `C:\Users\a\Documents\x.docx` {
		t.Errorf("rename: %+v %v", got, ok)
	}
	for op, want := range map[etw.FileOp]Op{etw.FileCreate: OpCreate, etw.FileWrite: OpWrite, etw.FileDelete: OpDelete} {
		g, ok := FromETW(etw.FileEvent{Op: op, Path: `\Device\HarddiskVolume3\a`}, vm)
		if !ok || g.Op != want {
			t.Errorf("op %v: %+v %v", op, g, ok)
		}
	}
	if _, ok := FromETW(etw.FileEvent{Op: 0}, vm); ok {
		t.Error("unknown op must be dropped")
	}
}
