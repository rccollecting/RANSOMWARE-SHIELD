package evtlog

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// XML con la forma exacta de los eventos de Windows Server 2022 (grabados en
// el laboratorio; se cambiaron nombres de equipo, usuario y rutas).
const sysHeader = `<System><Provider Name='Microsoft-Windows-Windows Defender' Guid='{11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78}'/><EventID>%d</EventID><Version>0</Version><Level>3</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8000000000000000</Keywords><TimeCreated SystemTime='2026-12-09T12:40:27.4396277Z'/><EventRecordID>31</EventRecordID><Correlation/><Execution ProcessID='3080' ThreadID='4336'/><Channel>Microsoft-Windows-Windows Defender/Operational</Channel><Computer>LAB-HOST</Computer><Security UserID='S-1-5-18'/></System>`

func defenderXML(id int, data string) []byte {
	return []byte(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>` + fmt.Sprintf(sysHeader, id) + `<EventData>` + data + `</EventData></Event>`)
}

func detectionData(threat, category, catID, path, action string) string {
	return `<Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Product Version'>4.18.2104.5</Data>` +
		`<Data Name='Detection ID'>{BCE07197-3F6E-4985-9D60-DDC8C0354D30}</Data><Data Name='Detection Time'>2026-12-09T12:40:27.413Z</Data>` +
		`<Data Name='Unused'></Data><Data Name='Unused2'></Data><Data Name='Threat ID'>2147741618</Data>` +
		`<Data Name='Threat Name'>` + threat + `</Data><Data Name='Severity ID'>5</Data><Data Name='Severity Name'>Severe</Data>` +
		`<Data Name='Category ID'>` + catID + `</Data><Data Name='Category Name'>` + category + `</Data>` +
		`<Data Name='FWLink'>https://go.microsoft.com/fwlink/?linkid=37020&amp;name=x&amp;threatid=2147741618&amp;enterprise=0</Data>` +
		`<Data Name='Status Code'>1</Data><Data Name='Source Name'>Real-Time Protection</Data>` +
		`<Data Name='Process Name'>C:\Tools\editor.exe</Data><Data Name='Detection User'>LAB-HOST\usuario</Data>` +
		`<Data Name='Path'>` + path + `</Data><Data Name='Action Name'>` + action + `</Data>`
}

func TestDefenderDetection(t *testing.T) {
	cases := []struct {
		name, threat, cat, catID, path string
		wantVariant                    string
		wantPath                       string
		wantPID                        uint32
	}{
		{"ransomware", "Ransom:Win32/Testfam.A", "Ransomware", "50", `file:_C:\src\x.go.tmp`, "", `C:\src\x.go.tmp`, 0},
		{"otra familia", "Trojan:Win32/Example.B", "Trojan", "8", `file:_C:\Users\ana\Downloads\a.exe; process:_pid:4321,ProcessStart:133000000000000000`, "other", `C:\Users\ana\Downloads\a.exe`, 4321},
		{"categoría ransomware sin prefijo", "Behavior:Win32/Example", "Ransomware", "50", `process:_pid:77,ProcessStart:1`, "", "", 77},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, err := ParseXML(defenderXML(1116, detectionData(c.threat, c.cat, c.catID, c.path, "Not Applicable")))
			if err != nil {
				t.Fatal(err)
			}
			sig, ok := DefenderSignal(ev)
			if !ok || sig.Type != shieldv1.SigDefenderDetection {
				t.Fatalf("sig=%+v ok=%v", sig, ok)
			}
			if sig.Detail["variant"] != c.wantVariant || sig.Path != c.wantPath || sig.PID != c.wantPID {
				t.Fatalf("variant=%q path=%q pid=%d", sig.Detail["variant"], sig.Path, sig.PID)
			}
			if sig.Detail["threat_name"] != c.threat || sig.Detail["process_image"] != `C:\Tools\editor.exe` {
				t.Fatalf("detalle=%v", sig.Detail)
			}
			if !sig.TS.Equal(time.Date(2026, 12, 9, 12, 40, 27, 439627700, time.UTC)) {
				t.Fatalf("TS=%v", sig.TS)
			}
		})
	}
	ev, _ := ParseXML(defenderXML(1117, detectionData("Ransom:Win32/Testfam.A", "Ransomware", "50", `file:_C:\a`, "Quarantine")))
	if sig, ok := DefenderSignal(ev); !ok || sig.Detail["action"] != "Quarantine" || sig.Detail["detection_id"] == "" {
		t.Fatalf("1117: %+v", sig)
	}
}

func TestDefenderCFA(t *testing.T) {
	data := `<Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Product Version'>4.18.2104.5</Data>` +
		`<Data Name='Detection Time'>2026-12-09T10:00:00.000Z</Data><Data Name='User'>LAB-HOST\usuario</Data>` +
		`<Data Name='Path'>C:\Users\usuario\Documents\presupuesto.xlsx</Data><Data Name='Process Name'>C:\Temp\cifrador.exe</Data>` +
		`<Data Name='Security intelligence Version'>1.321.69.0</Data><Data Name='Engine Version'>1.1.17300.4</Data>`
	for id, variant := range map[int]string{1123: "", 1124: "audit"} {
		ev, err := ParseXML(defenderXML(id, data))
		if err != nil {
			t.Fatal(err)
		}
		sig, ok := DefenderSignal(ev)
		if !ok || sig.Type != shieldv1.SigDefenderCFABlock || sig.Detail["variant"] != variant {
			t.Fatalf("%d: %+v", id, sig)
		}
		if sig.Path != `C:\Users\usuario\Documents\presupuesto.xlsx` || sig.Detail["process_image"] != `C:\Temp\cifrador.exe` {
			t.Fatalf("%d: %+v", id, sig)
		}
	}
}

func TestDefenderTamper(t *testing.T) {
	ev, _ := ParseXML(defenderXML(5001, `<Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Product Version'>4.18.2104.5</Data>`))
	if sig, ok := DefenderSignal(ev); !ok || sig.Type != shieldv1.SigDefenderTamper || sig.Detail["reason"] != "realtime_protection_disabled" {
		t.Fatalf("5001: %+v", sig)
	}
	cfg := func(oldV, newV string) string {
		return `<Data Name='Product Name'>Microsoft Defender Antivirus</Data><Data Name='Product Version'>4.18.2104.5</Data>` +
			`<Data Name='Old Value'>` + oldV + `</Data><Data Name='New Value'>` + newV + `</Data>`
	}
	cases := []struct {
		oldV, newV string
		want       bool
	}{
		{"", `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp = 0x0`, true},
		{`N/A\Exclusions\Paths\C:\Temp = `, `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions\.lock = 0x0`, true},
		{`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp = 0x0`, "", false}, // la quitaron
		// Cambios grabados en el laboratorio que NO son exclusiones.
		{`HKLM\SOFTWARE\Microsoft\Windows Defender\ServiceStartStates = 0x1`, `Default\ServiceStartStates = 0x0`, false},
		{`HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection = 0x2`, `HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection = 0x0`, false},
	}
	for _, c := range cases {
		ev, err := ParseXML(defenderXML(5007, cfg(c.oldV, c.newV)))
		if err != nil {
			t.Fatal(err)
		}
		sig, ok := DefenderSignal(ev)
		if ok != c.want {
			t.Errorf("5007 %q -> %q: ok=%v", c.oldV, c.newV, ok)
		}
		if ok && (sig.Type != shieldv1.SigDefenderTamper || sig.Detail["reason"] != "exclusion_added" || !strings.Contains(sig.Detail["exclusion"], `\Exclusions\`)) {
			t.Errorf("5007: %+v", sig)
		}
	}
	ev, _ = ParseXML(defenderXML(1150, `<Data Name='Product Name'>x</Data>`))
	if _, ok := DefenderSignal(ev); ok {
		t.Fatal("1150 (salud) no es señal")
	}
}

func utf16Hex(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u)+2)
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func scmXML(id int, data string) []byte {
	return []byte(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/>` +
		fmt.Sprintf(`<EventID Qualifiers='16384'>%d</EventID>`, id) +
		`<Version>0</Version><Level>4</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-12-09T12:21:45.6820567Z'/><EventRecordID>858</EventRecordID><Correlation/><Execution ProcessID='852' ThreadID='7596'/><Channel>System</Channel><Computer>LAB-HOST</Computer><Security/></System>` +
		`<EventData>` + data + `</EventData></Event>`)
}

func TestSCM7036(t *testing.T) {
	lists := DefaultServiceLists()
	attributed := ""
	deps := SCMDeps{Attribute: func(svc string, at time.Time) (uint32, bool) {
		attributed = svc
		return 5150, true
	}}
	cases := []struct {
		binary   string
		param    string
		wantType shieldv1.SignalType
	}{
		// Grabado: AppXSvc pasa a running -> nada.
		{"41007000700058005300760063002F0034000000", "running", ""},
		{utf16Hex("VSS/1"), "stopped", shieldv1.SigBackupServiceStopped},
		{utf16Hex("VeeamTransportSvc/1"), "detenido", shieldv1.SigBackupServiceStopped},
		{utf16Hex("WinDefend/1"), "stopped", shieldv1.SigDefenderTamper},
		{utf16Hex("VSS/4"), "running", ""},
		{utf16Hex("Spooler/1"), "stopped", ""},
	}
	for _, c := range cases {
		ev, err := ParseXML(scmXML(7036, `<Data Name='param1'>Algo</Data><Data Name='param2'>`+c.param+`</Data><Binary>`+c.binary+`</Binary>`))
		if err != nil {
			t.Fatal(err)
		}
		sig, ok := SCMSignal(ev, lists, deps)
		if c.wantType == "" {
			if ok {
				t.Errorf("%s: no debería disparar: %+v", ev.BinaryUTF16(), sig)
			}
			continue
		}
		if !ok || sig.Type != c.wantType || sig.PID != 5150 || sig.Detail["change"] != "stopped" {
			t.Errorf("%s: %+v ok=%v", ev.BinaryUTF16(), sig, ok)
		}
	}
	if attributed != "WinDefend" {
		t.Fatalf("atribución pedida para %q", attributed)
	}
}

func TestSCM7040(t *testing.T) {
	lists := DefaultServiceLists()
	mk := func(svc, newType string) Event {
		ev, err := ParseXML(scmXML(7040, `<Data Name='param1'>Nombre</Data><Data Name='param2'>demand start</Data><Data Name='param3'>`+newType+`</Data><Data Name='param4'>`+svc+`</Data>`))
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	// Sin acceso al SCM: se usa el texto.
	if sig, ok := SCMSignal(mk("wbengine", "disabled"), lists, SCMDeps{}); !ok || sig.Type != shieldv1.SigBackupServiceStopped || sig.Detail["change"] != "disabled" {
		t.Fatalf("wbengine: %+v", sig)
	}
	// Grabado: W32Time deshabilitado no está en la lista.
	if _, ok := SCMSignal(mk("W32Time", "disabled"), lists, SCMDeps{}); ok {
		t.Fatal("W32Time no está vigilado")
	}
	// Con acceso al SCM gana el tipo real (independiente del idioma).
	deps := SCMDeps{StartType: func(string) (uint32, bool) { return 4, true }}
	if _, ok := SCMSignal(mk("VSS", "Deshabilitado (texto raro)"), lists, deps); !ok {
		t.Fatal("VSS deshabilitado según el SCM")
	}
	deps = SCMDeps{StartType: func(string) (uint32, bool) { return 3, true }}
	if _, ok := SCMSignal(mk("VSS", "disabled"), lists, deps); ok {
		t.Fatal("el SCM dice demand start: no dispara")
	}
}

func TestSCM7045(t *testing.T) {
	lists := DefaultServiceLists()
	// La línea se arma por partes para que Defender no marque el fuente.
	bad := `%COMSPEC% /c ` + "vss" + "admin " + "de" + "lete " + "sha" + "dows /all /quiet"
	ev, err := ParseXML(scmXML(7045, `<Data Name='ServiceName'>XYZsvc</Data><Data Name='ImagePath'>`+bad+`</Data><Data Name='ServiceType'>user mode service</Data><Data Name='StartType'>demand start</Data><Data Name='AccountName'>LocalSystem</Data>`))
	if err != nil {
		t.Fatal(err)
	}
	sig, ok := SCMSignal(ev, lists, SCMDeps{})
	if !ok || sig.Type != shieldv1.SigShadowCopyDeleteCmd || sig.Detail["source"] != "scm_service_install" {
		t.Fatalf("7045: %+v ok=%v", sig, ok)
	}
	// Grabado: instalación legítima.
	ev, _ = ParseXML(scmXML(7045, `<Data Name='ServiceName'>Google Chrome Elevation Service (GoogleChromeElevationService)</Data><Data Name='ImagePath'>"C:\Program Files\Google\Chrome\Application\159.0.8154.59\elevation_service.exe"</Data>`))
	if _, ok := SCMSignal(ev, lists, SCMDeps{}); ok {
		t.Fatal("instalación legítima disparó")
	}
}

func TestClassify(t *testing.T) {
	l := DefaultServiceLists()
	cases := map[string]string{"vss": "backup", "VeeamBackupSvc": "backup", "BackupExecJobEngine": "backup", "AcronisAgent": "backup", "WinDefend": "av", "sense": "av", "Spooler": "", "": ""}
	for in, want := range cases {
		if got := l.Classify(in); got != want {
			t.Errorf("Classify(%q) = %q, quiero %q", in, got, want)
		}
	}
}

func TestParseXMLErrors(t *testing.T) {
	if _, err := ParseXML([]byte("<Event>")); err == nil {
		t.Fatal("XML roto debería fallar")
	}
	if _, err := ParseXML([]byte(`<Event><System><EventID>x</EventID></System></Event>`)); err == nil {
		t.Fatal("EventID inválido debería fallar")
	}
}
