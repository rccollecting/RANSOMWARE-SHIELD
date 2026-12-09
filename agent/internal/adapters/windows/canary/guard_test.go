package canary

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

func TestIndexLookups(t *testing.T) {
	entries := []Entry{
		{Path: `C:\Users\ana\Documents\!0Facturas_1234.docx`, Dir: `C:\Users\ana\Documents`},
		{Path: `C:\!0Balance_0001.pdf`, Dir: `C:\`},
		{Path: `C:\x\!0Viejo_0001.pdf`, Dir: `C:\x`, Retiring: true},
	}
	alias := func(p string) []string {
		if p == entries[0].Path {
			return []string{`C:\Users\ANA~1\DOCUME~1\!0FACT~1.DOC`, ""}
		}
		return nil
	}
	ix := NewIndex(entries, alias)
	if ix.Lookup(`c:\users\ana\documents\!0facturas_1234.DOCX`) == nil {
		t.Fatal("ruta larga sin distinguir mayúsculas")
	}
	if e := ix.Lookup(`C:\Users\ANA~1\DOCUME~1\!0FACT~1.DOC`); e == nil || e.Path != entries[0].Path {
		t.Fatal("alias 8.3")
	}
	if ix.Lookup(`C:\x\!0Viejo_0001.pdf`) != nil {
		t.Fatal("un canario en retiro no se vigila")
	}
	if ix.LookupInDir(`C:\`, "!0balance_0001.pdf") == nil || ix.LookupInDir(`C:\Users\ana\Documents\`, "!0Facturas_1234.docx") == nil {
		t.Fatal("búsqueda por carpeta")
	}
	if len(ix.Dirs()) != 2 {
		t.Fatalf("dirs = %v", ix.Dirs())
	}
}

func TestGuard(t *testing.T) {
	g := NewGuard()
	now := time.Unix(1000, 0)
	p := `C:\a\!0x.docx`
	if !g.Fire(p, 100, now) || g.Fire(p, 100, now.Add(time.Second)) {
		t.Fatal("enfriamiento por PID")
	}
	if !g.Fire(p, 200, now.Add(time.Second)) {
		t.Fatal("otro PID sí dispara")
	}
	if !g.RecentlyFired(`c:\A\!0X.docx`, now.Add(5*time.Second), 30*time.Second) || !g.Broken(p) {
		t.Fatal("registro de disparo")
	}
	g.Restored(p)
	if g.Broken(p) {
		t.Fatal("restaurado")
	}
	if !g.Fire(p, 100, now.Add(11*time.Second)) {
		t.Fatal("pasado el enfriamiento vuelve a disparar")
	}
	g.GC(now.Add(2 * time.Hour))
	if g.RecentlyFired(p, now.Add(2*time.Hour), 3*time.Hour) {
		t.Fatal("GC")
	}
}

func notifyEntry(action uint32, name string, last bool) []byte {
	u := utf16.Encode([]rune(name))
	n := 12 + 2*len(u)
	padded := (n + 3) &^ 3
	b := make([]byte, padded)
	if !last {
		binary.LittleEndian.PutUint32(b, uint32(padded))
	}
	binary.LittleEndian.PutUint32(b[4:], action)
	binary.LittleEndian.PutUint32(b[8:], uint32(2*len(u)))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[12+2*i:], c)
	}
	return b
}

func TestParseNotify(t *testing.T) {
	var buf []byte
	buf = append(buf, notifyEntry(ActionRenamedOldName, "!0Facturas_1234.docx", false)...)
	buf = append(buf, notifyEntry(ActionRenamedNewName, "!0Facturas_1234.docx.lockbit", false)...)
	buf = append(buf, notifyEntry(ActionModified, "Señuelo ñ.txt", true)...)
	got := ParseNotify(buf)
	if len(got) != 3 || got[0].Action != ActionRenamedOldName || got[1].Name != "!0Facturas_1234.docx.lockbit" || got[2].Name != "Señuelo ñ.txt" {
		t.Fatalf("got %+v", got)
	}
	if ParseNotify(buf[:10]) != nil {
		t.Fatal("buffer truncado")
	}
}
