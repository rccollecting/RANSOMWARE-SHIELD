//go:build windows

package svc

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// maskFor devuelve los permisos que la DACL concede a sid.
func maskFor(t *testing.T, sddl string, sidType windows.WELL_KNOWN_SID_TYPE) uint32 {
	t.Helper()
	dacl, err := daclFromSDDL(sddl)
	if err != nil {
		t.Fatalf("SDDL inválida: %v", err)
	}
	want, err := windows.CreateWellKnownSid(sidType)
	if err != nil {
		t.Fatal(err)
	}
	var mask uint32
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(want) {
			mask |= uint32(ace.Mask)
		}
	}
	return mask
}

func TestHardenedServiceDACL(t *testing.T) {
	sys := maskFor(t, HardenedServiceSDDL, windows.WinLocalSystemSid)
	if sys&windows.SERVICE_STOP == 0 || sys&windows.SERVICE_START == 0 {
		t.Errorf("SYSTEM debe poder parar y arrancar: %#x", sys)
	}
	adm := maskFor(t, HardenedServiceSDDL, windows.WinBuiltinAdministratorsSid)
	if adm&windows.SERVICE_STOP != 0 {
		t.Errorf("Administrators NO debe poder parar el servicio: %#x", adm)
	}
	for _, deny := range []uint32{windows.SERVICE_CHANGE_CONFIG, windows.SERVICE_PAUSE_CONTINUE, windows.DELETE} {
		if adm&deny != 0 {
			t.Errorf("Administrators no debe tener %#x con la DACL endurecida", deny)
		}
	}
	need := uint32(windows.READ_CONTROL | windows.WRITE_DAC | windows.SERVICE_QUERY_STATUS)
	if adm&need != need {
		t.Errorf("Administrators necesita READ_CONTROL|WRITE_DAC para que uninstall restaure la DACL: %#x", adm)
	}
	def := maskFor(t, DefaultServiceSDDL, windows.WinBuiltinAdministratorsSid)
	if def&windows.SERVICE_STOP == 0 || def&windows.DELETE == 0 {
		t.Errorf("la DACL por defecto debe dejar parar y borrar a Administrators: %#x", def)
	}
}

func TestDirSDDLs(t *testing.T) {
	for _, s := range []string{DataDirSDDL, BinDirSDDL} {
		if _, err := daclFromSDDL(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	const fileAll = 0x1F01FF
	if m := maskFor(t, DataDirSDDL, windows.WinLocalSystemSid); m&fileAll != fileAll {
		t.Errorf("SYSTEM debe tener control total de los datos: %#x", m)
	}
	if m := maskFor(t, DataDirSDDL, windows.WinBuiltinUsersSid); m != 0 {
		t.Errorf("Users no debe tener acceso a los datos: %#x", m)
	}
}

func TestSecureDir(t *testing.T) {
	if !IsElevated() {
		t.Skip("requiere administrador")
	}
	dir := t.TempDir() + `\datos`
	if err := SecureDir(dir, DataDirSDDL); err != nil {
		t.Fatal(err)
	}
}
