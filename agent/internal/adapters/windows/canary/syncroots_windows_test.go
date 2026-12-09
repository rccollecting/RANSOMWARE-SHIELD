//go:build windows

package canary

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDropboxAndGoogleDriveRootsFromProfileFolders(t *testing.T) {
	prof := t.TempDir()
	dbx := filepath.Join(prof, `AppData\Local\Dropbox`)
	if err := os.MkdirAll(dbx, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dbx, "info.json"), []byte(`{"personal":{"path":"C:\\Users\\z\\Dropbox"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := dropboxRoots(prof); !reflect.DeepEqual(got, []string{`C:\Users\z\Dropbox`}) {
		t.Errorf("dropbox = %v", got)
	}
	if got := googleDriveRoots("S-1-5-21-0-0-0-0", prof); len(got) != 0 {
		t.Errorf("no Google Drive installed, got %v", got)
	}
	if err := os.Mkdir(filepath.Join(prof, "Google Drive"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := googleDriveRoots("S-1-5-21-0-0-0-0", prof); !reflect.DeepEqual(got, []string{filepath.Join(prof, "Google Drive")}) {
		t.Errorf("google drive mirror = %v", got)
	}
}
