//go:build windows

package canary

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func nextEvent(t *testing.T, w *DirWatcher, what string) FileEvent {
	t.Helper()
	select {
	case ev := <-w.Events():
		return ev
	case <-time.After(3 * time.Second):
		t.Fatalf("no event for %s", what)
	}
	return FileEvent{}
}

// Real ReadDirectoryChangesW on a temp dir; needs no elevation.
func TestDirWatcherSeesWriteRenameDeleteWithoutETW(t *testing.T) {
	dir := t.TempDir()
	w := NewDirWatcher(func(p string) bool { return filepath.Base(p) != "ignored.txt" }, nil)
	defer w.Close()
	if err := w.Set([]string{dir}); err != nil {
		t.Fatal(err)
	}
	// Changes before the reader goroutine issues its first read are not
	// reported (the hash check covers that gap); let it arm.
	time.Sleep(150 * time.Millisecond)
	f := filepath.Join(dir, "!000_Budget.xlsx")
	if err := os.WriteFile(f, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ev := nextEvent(t, w, "write"); ev.Op != OpWrite || !samePath(ev.Path, f) || !ev.Watcher || ev.PID != 0 {
		t.Errorf("write: %+v", ev)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	moved := f + ".locked"
	if err := os.Rename(f, moved); err != nil {
		t.Fatal(err)
	}
	var ren FileEvent
	for ren.Op != OpRename {
		ren = nextEvent(t, w, "rename")
		if samePath(ren.Path, filepath.Join(dir, "ignored.txt")) {
			t.Fatalf("filtered file leaked: %+v", ren)
		}
	}
	if !samePath(ren.OldPath, f) || !samePath(ren.Path, moved) {
		t.Errorf("rename: %+v", ren)
	}
	if err := os.Remove(moved); err != nil {
		t.Fatal(err)
	}
	var del FileEvent
	for del.Op != OpDelete {
		del = nextEvent(t, w, "delete")
	}
	if !samePath(del.Path, moved) {
		t.Errorf("delete: %+v", del)
	}
}

func TestDirWatcherStopsWhenDirectoryIsDropped(t *testing.T) {
	dir := t.TempDir()
	w := NewDirWatcher(func(string) bool { return true }, nil)
	defer w.Close()
	if err := w.Set([]string{dir}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if err := w.Set(nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(dir, "late.docx"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-w.Events():
		t.Errorf("unwatched dir still reports: %+v", ev)
	case <-time.After(500 * time.Millisecond):
	}
}
