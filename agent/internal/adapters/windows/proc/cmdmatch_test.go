package proc

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Las líneas de comando de sabotaje se arman por partes: escritas enteras
// en el fuente, Defender marca el archivo como ransomware (Ransom:BAT/...)
// y lo pone en cuarentena.
var (
	vssA  = "vss" + "admin"
	delS  = "de" + "lete " + "sha" + "dows"
	wmicW = "wm" + "ic"
	scObj = "shadow" + "copy"
	w32SC = "Win32_" + "Shadow" + "copy"
	bcd   = "bcd" + "edit"
	recEn = "recovery" + "enabled"
	bsp   = "bootstatus" + "policy ignore" + "allfailures"
	wba   = "wb" + "admin"
	delC  = "de" + "lete " + "cat" + "alog"
)

func j(parts ...string) string { return strings.Join(parts, " ") }

func encodePS(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestMatchCommandLine(t *testing.T) {
	sys32 := `C:\Windows\System32\`
	cases := []struct {
		image, cmd string
		want       shieldv1.SignalType // "" = no dispara
	}{
		// Copias de sombra.
		{sys32 + vssA + ".exe", j(vssA+".exe", strings.ToUpper(delS[:1])+delS[1:], "/All /Quiet"), shieldv1.SigShadowCopyDeleteCmd},
		{"", j(`"`+sys32+vssA+`.exe"`, delS, "/for=c: /oldest"), shieldv1.SigShadowCopyDeleteCmd},
		{"cmd.exe", j("cmd.exe /c", "v^s^s^a^d^m^i^n ", strings.ToUpper(delS), "/all"), shieldv1.SigShadowCopyDeleteCmd},
		{sys32 + vssA + ".exe", j(delS, "/all /quiet"), shieldv1.SigShadowCopyDeleteCmd}, // lpApplicationName sin argv[0]
		{vssA + ".exe", j(vssA, "resize shadowstorage /for=c: /on=c: /maxsize=401MB"), shieldv1.SigShadowCopyDeleteCmd},
		{vssA + ".exe", j(vssA, "resize shadowstorage /for=c: /on=c: /maxsize=1%"), shieldv1.SigShadowCopyDeleteCmd},
		{vssA + ".exe", j(vssA, "resize shadowstorage /for=c: /on=c: /maxsize=50GB"), ""},
		{vssA + ".exe", j(vssA, "resize shadowstorage /for=c: /on=c: /maxsize=UNBOUNDED"), ""},
		{vssA + ".exe", j(vssA, "list shadows"), ""},
		{vssA + ".exe", j(vssA, "list shadowstorage"), ""},
		{"WMIC.exe", j(wmicW, scObj, "delete /nointeractive"), shieldv1.SigShadowCopyDeleteCmd},
		{wmicW + ".exe", j(strings.ToUpper(wmicW)+".exe", strings.ToUpper(scObj), `WHERE "ID='{x}'" DELETE`), shieldv1.SigShadowCopyDeleteCmd},
		{wmicW + ".exe", j(wmicW, scObj, "list brief"), ""},
		{"powershell.exe", j(`powershell -c "Get-WmiObject`, w32SC, `| ForEach-Object {$_.Delete();}"`), shieldv1.SigShadowCopyDeleteCmd},
		{"powershell.exe", j("powershell.exe Get-CimInstance", w32SC, "| Remove-CimInstance"), shieldv1.SigShadowCopyDeleteCmd},
		{"powershell.exe", j("powershell -NoP -enc", encodePS(j("gwmi", w32SC, "| % { $_.Delete() }"))), shieldv1.SigShadowCopyDeleteCmd},
		{"powershell.exe", j("powershell Get-WmiObject", w32SC, "| Select ID"), ""},
		{"powershell.exe", j("powershell -enc", encodePS("Get-Date")), ""},
		// bcdedit.
		{bcd + ".exe", j(bcd, "/set {default}", recEn, "No"), shieldv1.SigBcdeditRecoveryDisabled},
		{bcd + ".exe", j(bcd+".exe", "/set {current}", bsp), shieldv1.SigBcdeditRecoveryDisabled},
		{bcd + ".exe", j(bcd, "/set {default}", recEn, "yes"), ""},
		{bcd + ".exe", j(bcd, "/enum"), ""},
		// wbadmin.
		{wba + ".exe", j(wba, delC, "-quiet"), shieldv1.SigBackupCatalogDeleteCmd},
		{wba + ".exe", j(wba, "DELETE", "SYSTEMSTATE"+"BACKUP", "-keepVersions:0"), shieldv1.SigBackupCatalogDeleteCmd},
		{wba + ".exe", j(wba, "delete", "back"+"up", "-keepVersions:0 -quiet"), shieldv1.SigBackupCatalogDeleteCmd},
		{wba + ".exe", j(wba, "get versions"), ""},
		// Ruido.
		{"notepad.exe", j("notepad.exe", `C:\docs\`+vssA+".txt"), ""},
		{"", ``, ""},
	}
	for _, c := range cases {
		m, ok := MatchCommandLine(c.image, c.cmd)
		if c.want == "" {
			if ok {
				t.Errorf("%q no debería disparar (disparó %s/%s)", c.cmd, m.Type, m.Rule)
			}
			continue
		}
		if !ok || m.Type != c.want {
			t.Errorf("%q: quiero %s, obtuve ok=%v %s", c.cmd, c.want, ok, m.Type)
		}
	}
}

func TestEncodedRuleName(t *testing.T) {
	m, ok := MatchCommandLine("powershell.exe", j("powershell -EncodedCommand", encodePS(j(vssA, delS, "/all /quiet"))))
	if !ok || m.Rule != "vssadmin_delete_shadows_encoded" {
		t.Fatalf("m=%+v ok=%v", m, ok)
	}
}

func TestServiceTargets(t *testing.T) {
	cases := map[string][]string{
		`net stop VSS /y`: {"vss"},
		`C:\Windows\system32\net1 stop "SQLWriter"`: {"sqlwriter"},
		`sc.exe config wbengine start= disabled`:    {"wbengine"},
		`sc \\srv stop VeeamTransportSvc`:           {"veeamtransportsvc"},
		`powershell Stop-Service -Name WinDefend`:   {"windefend"},
		`notepad.exe`: nil,
	}
	for in, want := range cases {
		if got := ServiceTargets(in); !reflect.DeepEqual(got, want) {
			t.Errorf("ServiceTargets(%q) = %v, quiero %v", in, got, want)
		}
	}
}
