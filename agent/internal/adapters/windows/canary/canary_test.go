package canary

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var t0 = time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)

func openZip(t *testing.T, b []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("no es un zip válido: %v", err)
	}
	parts := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		// Cada parte tiene que ser XML bien formado.
		dec := xml.NewDecoder(bytes.NewReader(data))
		for {
			if _, err := dec.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s: XML inválido: %v", f.Name, err)
			}
		}
		parts[f.Name] = string(data)
	}
	return parts
}

func TestDocxValid(t *testing.T) {
	b, err := Generate(KindDocx, 42, t0)
	if err != nil {
		t.Fatal(err)
	}
	parts := openZip(t, b)
	for _, p := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "docProps/core.xml", "docProps/app.xml"} {
		if _, ok := parts[p]; !ok {
			t.Fatalf("falta la parte %s", p)
		}
	}
	if !strings.Contains(parts["[Content_Types].xml"], "wordprocessingml.document.main+xml") {
		t.Fatal("content type de documento")
	}
	if !strings.Contains(parts["_rels/.rels"], `Target="word/document.xml"`) {
		t.Fatal("relación al documento")
	}
	if strings.Count(parts["word/document.xml"], "<w:p>") < 7 {
		t.Fatal("documento sin párrafos")
	}
	b2, _ := Generate(KindDocx, 42, t0)
	if !bytes.Equal(b, b2) {
		t.Fatal("la generación debería ser determinista (mismo hash al redesplegar)")
	}
	b3, _ := Generate(KindDocx, 43, t0)
	if bytes.Equal(b, b3) {
		t.Fatal("otra semilla, otro contenido")
	}
}

func TestXlsxValid(t *testing.T) {
	b, err := Generate(KindXlsx, 7, t0)
	if err != nil {
		t.Fatal(err)
	}
	parts := openZip(t, b)
	for _, p := range []string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/worksheets/sheet1.xml", "xl/styles.xml", "docProps/core.xml"} {
		if _, ok := parts[p]; !ok {
			t.Fatalf("falta la parte %s", p)
		}
	}
	if !strings.Contains(parts["xl/workbook.xml"], `r:id="rId1"`) || !strings.Contains(parts["xl/_rels/workbook.xml.rels"], `Id="rId1"`) {
		t.Fatal("la hoja no está relacionada")
	}
	if strings.Count(parts["xl/worksheets/sheet1.xml"], "<row ") < 11 {
		t.Fatal("hoja sin filas")
	}
}

func TestPDFValid(t *testing.T) {
	b, err := Generate(KindPDF, 99, t0)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.HasPrefix(s, "%PDF-1.4") || !strings.HasSuffix(s, "%%EOF\n") {
		t.Fatal("encabezado o fin de PDF")
	}
	// startxref apunta a "xref" y cada entrada de la tabla a "N 0 obj".
	m := regexp.MustCompile(`startxref\n(\d+)\n`).FindStringSubmatch(s)
	if m == nil {
		t.Fatal("sin startxref")
	}
	xref, _ := strconv.Atoi(m[1])
	if !strings.HasPrefix(s[xref:], "xref\n0 6\n") {
		t.Fatalf("startxref=%d no apunta a la tabla", xref)
	}
	entries := regexp.MustCompile(`(\d{10}) 00000 n `).FindAllStringSubmatch(s[xref:], -1)
	if len(entries) != 5 {
		t.Fatalf("%d entradas en xref", len(entries))
	}
	for i, e := range entries {
		off, _ := strconv.Atoi(e[1])
		want := strconv.Itoa(i+1) + " 0 obj"
		if !strings.HasPrefix(s[off:], want) {
			t.Fatalf("entrada %d apunta a %q", i+1, s[off:off+10])
		}
	}
	// /Length del stream es exacto.
	lm := regexp.MustCompile(`<< /Length (\d+) >>\nstream\n`).FindStringSubmatchIndex(s)
	n, _ := strconv.Atoi(s[lm[2]:lm[3]])
	if !strings.HasPrefix(s[lm[1]+n:], "endstream") {
		t.Fatal("/Length del stream no coincide")
	}
	if !strings.Contains(s, "/Type /Catalog") {
		t.Fatal("sin catálogo")
	}
}

func TestNaming(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	n1, s1 := Name(secret, `C:\Users\ana\Documents`, KindDocx, 100)
	n2, s2 := Name(secret, `c:\users\ana\documents\`, KindDocx, 100)
	if n1 != n2 || s1 != s2 {
		t.Fatal("el nombre no depende de mayúsculas ni de la barra final")
	}
	if !regexp.MustCompile(`^!0[A-Za-z]+_\d{4}\.docx$`).MatchString(n1) || !LooksLikeCanary(n1) {
		t.Fatalf("nombre %q", n1)
	}
	n3, _ := Name(secret, `C:\Users\ana\Documents`, KindDocx, 101)
	n4, _ := Name([]byte("otro-secreto-otro-secreto-123456"), `C:\Users\ana\Documents`, KindDocx, 100)
	if n3 == n1 && n4 == n1 {
		t.Fatal("el nombre debería rotar con el período y variar con el secreto")
	}
	if Period(t0, 30) != Period(t0.Add(time.Hour), 30) {
		t.Fatal("mismo período")
	}
	if Period(t0, 30) == Period(t0.Add(31*24*time.Hour), 30) {
		t.Fatal("otro período a los 31 días")
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", StateFile)
	s, err := LoadState(p)
	if err != nil || len(s.Canaries) != 0 {
		t.Fatalf("estado inicial: %+v %v", s, err)
	}
	sec := s.SecretBytes()
	if len(sec) != 32 || s.Secret == "" {
		t.Fatal("secreto")
	}
	s.Canaries = []Entry{{Path: `C:\x\!0a.docx`, Kind: KindDocx, SHA256: "ab", Created: t0}}
	if err := SaveState(p, s); err != nil {
		t.Fatal(err)
	}
	s2, err := LoadState(p)
	if err != nil || len(s2.Canaries) != 1 || s2.Canaries[0].Path != `C:\x\!0a.docx` || !bytes.Equal(s2.SecretBytes(), sec) {
		t.Fatalf("releído: %+v %v", s2, err)
	}
}

// fakeFS simula el disco para la detección de sincronización.
type fakeFS struct {
	attrs  map[string][2]uint32
	files  map[string][]byte
	labels map[string]string
}

func (f fakeFS) Attrs(p string) (uint32, uint32, bool) {
	a, ok := f.attrs[strings.ToLower(p)]
	if !ok {
		if _, ok := f.files[strings.ToLower(p)]; ok {
			return 0x20, 0, true
		}
	}
	return a[0], a[1], ok
}

func (f fakeFS) ReadSmall(p string) ([]byte, bool) {
	b, ok := f.files[strings.ToLower(p)]
	return b, ok
}

func (f fakeFS) VolumeLabel(p string) string { return f.labels[strings.ToUpper(p[:1])] }

func utf16le(s string) []byte {
	b := []byte{0xFF, 0xFE}
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return b
}

func TestSyncDetection(t *testing.T) {
	fs := fakeFS{
		attrs: map[string][2]uint32{
			`c:\users\leo\box`:         {0x10 | 0x400, 0x9000301A}, // reparse cloud
			`c:\users\leo\pin`:         {0x10 | 0x00080000, 0},     // pinned
			`c:\users\leo\.x`:          {0x10, 0},
			`c:\data\.dropbox`:         {0x20, 0},
			`c:\gd\.tmp.drivedownload`: {0x10 | 0x2, 0},
		},
		files: map[string][]byte{
			`c:\users\ana\my drive\desktop.ini`:  []byte("[.ShellClassInfo]\r\nIconResource=C:\\Program Files\\Google\\Drive File Stream\\82.0\\GoogleDriveFS.exe,23\r\n"),
			`c:\users\ana\onedrive\desktop.ini`:  utf16le("[.ShellClassInfo]\r\nIconResource=C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe,0\r\n"),
			`c:\users\ana\documents\desktop.ini`: utf16le("[.ShellClassInfo]\r\nLocalizedResourceName=@%SystemRoot%\\system32\\shell32.dll,-21770\r\n"),
		},
		labels: map[string]string{"G": "Google Drive"},
	}
	d := Detector{
		Roots: SyncSet{
			{Path: `C:\Users\bob\OneDrive - Contoso`, Provider: ProviderOneDrive, Source: "onedrive_account"},
			{Path: `D:\Dropbox\`, Provider: ProviderDropbox, Source: "dropbox_info"},
		},
		FS: fs,
	}
	cases := []struct {
		dir  string
		want string
	}{
		{`C:\Users\bob\OneDrive - Contoso\Documents`, ProviderOneDrive},
		{`C:\Users\bob\OneDrive - Contoso`, ProviderOneDrive},
		{`C:\Users\bob\OneDrive - Contoso Ltd`, ""}, // prefijo de texto, no de carpeta
		{`D:\Dropbox\Fotos`, ProviderDropbox},
		{`G:\My Drive`, ProviderGoogleDrive},
		{`C:\Users\ana\My Drive\Trabajo`, ProviderGoogleDrive},
		{`C:\Users\ana\OneDrive\Documents`, ProviderOneDrive},
		{`C:\Users\ana\Documents`, ""},
		{`C:\Users\ana`, ""},
		{`C:\Users\leo\Box\x`, ProviderCloudFiles},
		{`C:\Users\leo\Pin`, ProviderCloudFiles},
		{`C:\Data\Sub`, ProviderDropbox},
		{`C:\GD\Sub\Sub2`, ProviderGoogleDrive},
		{`C:\`, ""},
	}
	for _, c := range cases {
		r, ok := d.Synced(c.dir)
		if (c.want == "") == ok || (ok && r.Provider != c.want) {
			t.Errorf("%s: sincronizada=%v %+v, quiero %q", c.dir, ok, r, c.want)
		}
	}
}

func TestParseDropboxInfo(t *testing.T) {
	got := ParseDropboxInfo([]byte(`{"personal": {"path": "C:\\Users\\ana\\Dropbox", "host": 1, "is_team": false}, "business": {"path": "C:\\Users\\ana\\Dropbox (Empresa)"}}`))
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if ParseDropboxInfo([]byte("no es json")) != nil {
		t.Fatal("json inválido")
	}
	if ProviderFromSyncRootID(`OneDrive!S-1-5-21-1-2-3-1001!Business1|{x}`) != ProviderOneDrive ||
		ProviderFromSyncRootID(`GoogleDriveFS!S-1-5-21!x`) != ProviderGoogleDrive ||
		ProviderFromSyncRootID(`Dropbox!S-1-5-21!x`) != ProviderDropbox ||
		ProviderFromSyncRootID(`Box!x`) != ProviderCloudFiles {
		t.Fatal("proveedor por id de SyncRootManager")
	}
}

func TestPlanSkipsSyncedAndFallsBack(t *testing.T) {
	pol := shieldv1.CanaryPolicy{Enabled: true, Locations: []string{
		shieldv1.CanaryDocuments, shieldv1.CanaryDesktop, shieldv1.CanaryPictures,
		shieldv1.CanaryVolumeRoots, shieldv1.CanaryShareRoots,
	}, RotateDays: 30}
	set := SyncSet{{Path: `C:\Users\ana\OneDrive`, Provider: ProviderOneDrive}, {Path: `C:\Users\leo`, Provider: ProviderDropbox}}
	in := PlanInput{
		Policy: pol,
		Profiles: []Profile{
			{SID: "S-1-5-21-1-2-3-1001", Root: `C:\Users\ana`, Folders: map[string]string{
				shieldv1.CanaryDocuments: `C:\Users\ana\OneDrive\Documents`, // Known Folder Move
				shieldv1.CanaryDesktop:   `C:\Users\ana\OneDrive\Desktop`,
				shieldv1.CanaryPictures:  `C:\Users\ana\Pictures`,
			}},
			{SID: "S-1-5-21-1-2-3-1002", Root: `C:\Users\leo`, Folders: map[string]string{
				shieldv1.CanaryDocuments: `C:\Users\leo\Documents`,
			}},
			{SID: "S-1-5-21-1-2-3-1003", Root: `C:\Users\eva`, Folders: map[string]string{
				shieldv1.CanaryDocuments: `C:\Users\eva\Documents`,
				shieldv1.CanaryDesktop:   `C:\Users\eva\Desktop`,
			}},
		},
		Volumes: []string{`C:\`, `D:\`},
		Shares:  []Share{{Name: "Datos", Path: `D:\`}, {Name: "Compras", Path: `D:\Compras`}},
		Exists:  func(d string) bool { return !strings.Contains(d, "eva\\Desktop") },
		Synced:  func(d string) (SyncRoot, bool) { return set.Covering(d) },
	}
	pl, skipped := Plan(in)
	got := map[string]Placement{}
	for _, p := range pl {
		got[p.Dir] = p
	}
	want := map[string]string{
		`C:\Users\ana\Pictures`:  shieldv1.CanaryPictures,
		`C:\Users\ana`:           shieldv1.CanaryProfileRoot, // reemplazo de documentos/escritorio
		`C:\Users\eva\Documents`: shieldv1.CanaryDocuments,
		`C:\`:                    shieldv1.CanaryVolumeRoots,
		`D:\`:                    shieldv1.CanaryVolumeRoots,
		`D:\Compras`:             shieldv1.CanaryShareRoots,
	}
	if len(got) != len(want) {
		t.Fatalf("placements = %+v", pl)
	}
	for d, loc := range want {
		if got[d].Location != loc {
			t.Errorf("%s: %+v, quiero %s", d, got[d], loc)
		}
	}
	if !got[`D:\`].Share || !got[`D:\Compras`].Share || got[`C:\`].Share {
		t.Error("marca de share")
	}
	if _, ok := got[`C:\Users\eva`]; ok {
		t.Error("eva no necesita raíz de perfil: no hay ubicaciones sincronizadas")
	}
	// ana: documentos y escritorio salteados; leo: documentos y raíz salteados.
	if len(skipped) != 4 {
		t.Fatalf("skipped = %v", skipped)
	}
	if !strings.Contains(strings.Join(skipped, "|"), `documents: C:\Users\ana\OneDrive\Documents (onedrive)`) {
		t.Fatalf("skipped = %v", skipped)
	}
	if pl2, _ := Plan(PlanInput{Policy: shieldv1.CanaryPolicy{Enabled: false, Locations: pol.Locations}}); pl2 != nil {
		t.Fatal("política apagada")
	}
}

func TestReconcileRotationAndRemoval(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	pls := []Placement{{Location: shieldv1.CanaryDocuments, Dir: `C:\Users\ana\Documents`}, {Location: shieldv1.CanaryVolumeRoots, Dir: `C:\`}}
	p1 := Desired(secret, pls, nil, 100, t0)
	if len(p1) != 6 {
		t.Fatalf("%d canarios", len(p1))
	}
	d := Reconcile(nil, p1)
	if len(d.Create) != 6 || len(d.Remove) != 0 {
		t.Fatalf("primer despliegue: %+v", d)
	}
	// Mismo período: nada que hacer.
	d = Reconcile(p1, Desired(secret, pls, nil, 100, t0.Add(time.Hour)))
	if len(d.Create) != 0 || len(d.Keep) != 6 || len(d.Remove) != 0 {
		t.Fatalf("sin cambios: %+v", d)
	}
	// Rotación: todos nuevos, todos los viejos se borran.
	d = Reconcile(p1, Desired(secret, pls, nil, 101, t0))
	if len(d.Create) != 6 || len(d.Remove) != 6 {
		t.Fatalf("rotación: create=%d remove=%d", len(d.Create), len(d.Remove))
	}
	// Documentos pasa a sincronizarse: se retiran sus 3 canarios.
	d = Reconcile(p1, Desired(secret, pls[1:], nil, 100, t0))
	if len(d.Remove) != 3 || len(d.Keep) != 3 {
		t.Fatalf("retiro: %+v", d)
	}
	for _, e := range d.Remove {
		if e.Dir != `C:\Users\ana\Documents` {
			t.Fatalf("borraría %s", e.Path)
		}
	}
	// Un canario que quedó a medio retirar se termina de borrar.
	half := append([]Entry(nil), p1...)
	half[0].Retiring = true
	d = Reconcile(half, Desired(secret, pls[1:], nil, 100, t0))
	if len(d.Remove) != 3 {
		t.Fatalf("retiro pendiente: %+v", d.Remove)
	}
}
