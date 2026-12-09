package filemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var t0 = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

const vol = `\Device\HarddiskVolume3`

func types(fs []Finding) map[shieldv1.SignalType]int {
	m := map[shieldv1.SignalType]int{}
	for _, f := range fs {
		m[f.Type]++
	}
	return m
}

func TestMassFileModification(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	// 200 escrituras repartidas en 5 carpetas en 5 s.
	for i := 0; i < 200; i++ {
		p := fmt.Sprintf(`%s\Users\ana\Documents\c%d\f%d.docx`, vol, i%5, i)
		all = append(all, a.Add(Event{PID: 1234, TS: t0.Add(time.Duration(i) * 25 * time.Millisecond), Op: OpWrite, Path: p})...)
	}
	got := types(all)
	if got[shieldv1.SigMassFileModification] != 1 {
		t.Fatalf("hallazgos = %v", got)
	}
	f := all[len(all)-1]
	if f.PID != 1234 || f.Detail["files"] != "200" || f.Detail["folders"] != "5" {
		t.Fatalf("detalle = %+v", f)
	}
}

func TestMassFileModificationNeedsFolders(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	// 500 archivos pero en 4 carpetas: no alcanza (por ejemplo, una copia).
	for i := 0; i < 500; i++ {
		p := fmt.Sprintf(`%s\Users\ana\Documents\c%d\f%d.docx`, vol, i%4, i)
		all = append(all, a.Add(Event{PID: 1, TS: t0, Op: OpWrite, Path: p})...)
	}
	all = nil
	a = NewAggregator(DefaultConfig())
	for i := 0; i < 500; i++ {
		p := fmt.Sprintf(`%s\Users\ana\Documents\c%d\f%d.docx`, vol, i%4, i)
		all = append(all, a.Add(Event{PID: 1234, TS: t0, Op: OpWrite, Path: p})...)
	}
	if len(all) != 0 {
		t.Fatalf("no debería disparar: %v", types(all))
	}
	// Muchas escrituras al MISMO archivo cuentan una sola vez.
	a = NewAggregator(DefaultConfig())
	for i := 0; i < 1000; i++ {
		p := fmt.Sprintf(`%s\Users\ana\c%d\same.docx`, vol, i%5)
		all = append(all, a.Add(Event{PID: 1234, TS: t0, Op: OpWrite, Path: p})...)
	}
	if len(all) != 0 {
		t.Fatalf("5 archivos no son escritura masiva: %v", types(all))
	}
}

func TestWindowExpires(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	// 150 archivos, pasan 11 s, otros 150: nunca hay 200 dentro de 10 s.
	for i := 0; i < 150; i++ {
		all = append(all, a.Add(Event{PID: 9, TS: t0, Op: OpWrite, Path: fmt.Sprintf(`%s\data\d%d\a%d.xlsx`, vol, i%6, i)})...)
	}
	a.Tick(t0.Add(11 * time.Second))
	for i := 0; i < 150; i++ {
		all = append(all, a.Add(Event{PID: 9, TS: t0.Add(11 * time.Second), Op: OpWrite, Path: fmt.Sprintf(`%s\data\d%d\b%d.xlsx`, vol, i%6, i)})...)
	}
	if len(all) != 0 {
		t.Fatalf("no debería disparar: %v", types(all))
	}
}

func TestExtensionChangeBurst(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	for i := 0; i < 50; i++ {
		old := fmt.Sprintf(`%s\Users\ana\Pictures\IMG_%04d.jpg`, vol, i)
		all = append(all, a.Add(Event{PID: 77, TS: t0.Add(time.Duration(i) * 100 * time.Millisecond), Op: OpRename, Path: old, NewPath: old + ".lockbit"})...)
	}
	got := types(all)
	if got[shieldv1.SigExtensionChangeBurst] != 1 {
		t.Fatalf("hallazgos = %v", got)
	}
	for _, f := range all {
		if f.Type == shieldv1.SigExtensionChangeBurst && (f.Detail["extension"] != ".lockbit" || f.Detail["renames"] != "50") {
			t.Fatalf("detalle = %v", f.Detail)
		}
	}
}

func TestExtensionBenignRenames(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	for i := 0; i < 100; i++ {
		d := fmt.Sprintf(`%s\Users\ana\Downloads\f%d`, vol, i)
		// Descargas que terminan, guardado de Office y renombres sin cambio de extensión.
		all = append(all, a.Add(Event{PID: 5, TS: t0, Op: OpRename, Path: d + ".zip.crdownload", NewPath: d + ".zip"})...)
		all = append(all, a.Add(Event{PID: 5, TS: t0, Op: OpRename, Path: d + "~WRD0001.tmp", NewPath: d + ".docx"})...)
		all = append(all, a.Add(Event{PID: 5, TS: t0, Op: OpRename, Path: d + ".docx", NewPath: d + "_v2.docx"})...)
	}
	if types(all)[shieldv1.SigExtensionChangeBurst] != 0 {
		t.Fatalf("renombres benignos dispararon: %v", types(all))
	}
}

func TestRansomNoteSameNameFolders(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	for i := 0; i < 5; i++ {
		p := fmt.Sprintf(`%s\Users\ana\Documents\c%d\LEEME_AHORA.txt`, vol, i)
		all = append(all, a.Add(Event{PID: 66, TS: t0, Op: OpCreateNew, Path: p})...)
	}
	got := types(all)
	if got[shieldv1.SigRansomNoteCreated] != 1 {
		t.Fatalf("hallazgos = %v", got)
	}
	if all[0].Detail["rule"] != "same_name_folders" || all[0].Detail["folders"] != "5" {
		t.Fatalf("detalle = %v", all[0].Detail)
	}
}

func TestRansomNoteKnownPattern(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	fs := a.Add(Event{PID: 66, TS: t0, Op: OpCreateNew, Path: vol + `\Users\ana\Desktop\HOW_TO_DECRYPT.txt`})
	if len(fs) != 1 || fs[0].Type != shieldv1.SigRansomNoteCreated || fs[0].Detail["rule"] != "known_pattern" {
		t.Fatalf("hallazgos = %+v", fs)
	}
	// Cooldown: la segunda nota en otra carpeta no repite la señal enseguida.
	if fs := a.Add(Event{PID: 66, TS: t0.Add(time.Second), Op: OpCreateNew, Path: vol + `\Users\ana\Music\HOW_TO_DECRYPT.txt`}); len(fs) != 0 {
		t.Fatalf("repitió dentro del cooldown: %+v", fs)
	}
}

func TestBenignRepeatedNames(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	for i := 0; i < 50; i++ {
		all = append(all, a.Add(Event{PID: 8, TS: t0, Op: OpCreateNew, Path: fmt.Sprintf(`%s\proj\node_modules\p%d\LICENSE.txt`, vol, i)})...)
		all = append(all, a.Add(Event{PID: 8, TS: t0, Op: OpCreateNew, Path: fmt.Sprintf(`%s\proj\node_modules\p%d\index.js`, vol, i)})...)
	}
	if len(all) != 0 {
		t.Fatalf("nombres repetidos benignos dispararon: %v", types(all))
	}
}

func TestExclusionsAndSystemPIDs(t *testing.T) {
	a := NewAggregator(DefaultConfig())
	var all []Finding
	for i := 0; i < 400; i++ {
		// Windows Update escribiendo en \Windows y System (PID 4).
		all = append(all, a.Add(Event{PID: 999, TS: t0, Op: OpWrite, Path: fmt.Sprintf(`%s\Windows\WinSxS\d%d\f%d.dll`, vol, i%10, i)})...)
		all = append(all, a.Add(Event{PID: 4, TS: t0, Op: OpWrite, Path: fmt.Sprintf(`%s\Users\ana\d%d\f%d.doc`, vol, i%10, i)})...)
		all = append(all, a.Add(Event{PID: 998, TS: t0, Op: OpWrite, Path: fmt.Sprintf(`C:\Users\ana\AppData\Local\Temp\d%d\f%d.tmp`, i%10, i)})...)
	}
	if len(all) != 0 {
		t.Fatalf("exclusiones dispararon: %v", types(all))
	}
	// Una carpeta de usuario llamada "windows" NO se excluye (solo la raíz).
	if relPath(`\Device\HarddiskVolume3\Users\ana\windows\x.txt`) != `\users\ana\windows\x.txt` {
		t.Fatal(relPath(`\Device\HarddiskVolume3\Users\ana\windows\x.txt`))
	}
	if !a.excluded(`\Device\HarddiskVolume3\Windows\System32\x.dll`) || a.excluded(`\Device\HarddiskVolume3\Users\ana\windows\x.txt`) {
		t.Fatal("exclusión de raíz incorrecta")
	}
}

func TestPIDStateIsBounded(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxPIDs = 10
	a := NewAggregator(cfg)
	for i := 0; i < 100; i++ {
		a.Add(Event{PID: uint32(100 + i), TS: t0.Add(time.Duration(i) * time.Millisecond), Op: OpWrite, Path: vol + `\data\a.txt`})
	}
	if a.Tracked() > 10 {
		t.Fatalf("PIDs = %d", a.Tracked())
	}
	a.Tick(t0.Add(time.Minute))
	if a.Tracked() != 0 {
		t.Fatalf("PIDs inactivos no se liberaron: %d", a.Tracked())
	}
}

func TestIsKnownRansomNote(t *testing.T) {
	yes := []string{"_readme.txt", "HOW_TO_DECRYPT.txt", "Restore-My-Files.txt", "RECOVER-FILES.html", "how to unlock your files.hta", "info.hta", "#DECRYPT_MY_FILES#.txt"}
	no := []string{"readme.md", "notes.txt", "budget.xlsx", "decrypt.go", "restore.log", "LICENSE.txt"}
	for _, n := range yes {
		if !IsKnownRansomNote(n) {
			t.Errorf("%q debería ser nota", n)
		}
	}
	for _, n := range no {
		if IsKnownRansomNote(n) {
			t.Errorf("%q no debería ser nota", n)
		}
	}
}
