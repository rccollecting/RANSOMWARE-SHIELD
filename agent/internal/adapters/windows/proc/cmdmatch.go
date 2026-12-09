// Package proc observa inicios de proceso (ETW Kernel-Process y eventos MOF
// del system logger), lee la línea de comandos y detecta comandos de
// sabotaje de la recuperación (design §4.2, §4.3). Los matchers son lógica
// pura y se testean en cualquier SO.
package proc

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Match es un comando de sabotaje reconocido.
type Match struct {
	Type shieldv1.SignalType
	Rule string
}

var (
	spaceRun = regexp.MustCompile(`\s+`)

	reVssDelete     = regexp.MustCompile(`\bvssadmin(\.exe)?\b.*\bdelete\s+shadows\b`)
	reVssResize     = regexp.MustCompile(`\bvssadmin(\.exe)?\b.*\bresize\s+shadowstorage\b`)
	reMaxSize       = regexp.MustCompile(`/maxsize\s*=\s*(\d+(?:\.\d+)?)\s*(kb|mb|gb|tb|pb|eb|%|b)?\b`)
	reWmicShadowDel = regexp.MustCompile(`\bwmic(\.exe)?\b.*\bshadowcopy\b.*\bdelete\b`)
	reShadowClass   = regexp.MustCompile(`win32_shadowcopy`)
	reShadowDelVerb = regexp.MustCompile(`\.delete\(|remove-ciminstance|remove-wmiobject|\bdelete\b|invoke-cimmethod.*delete`)
	reBcdRecovery   = regexp.MustCompile(`\bbcdedit(\.exe)?\b.*\brecoveryenabled\s+(no|off|false|0)\b`)
	reBcdBootStatus = regexp.MustCompile(`\bbcdedit(\.exe)?\b.*\bbootstatuspolicy\s+ignoreallfailures\b`)
	reWbadminDelete = regexp.MustCompile(`\bwbadmin(\.exe)?\b.*\bdelete\s+(catalog|systemstatebackup|backup)\b`)
	reEncoded       = regexp.MustCompile(`(?:^|\s)-e(?:n|nc|nco|ncod|ncode|ncoded|ncodedc|ncodedco|ncodedcom|ncodedcomm|ncodedcomma|ncodedcomman|ncodedcommand)?\s+([a-z0-9+/=]{16,})`)
)

// Normalize baja a minúscula, saca comillas y escapes de cmd (^) y
// colapsa espacios: "V^s^S^admin  Delete  Shadows" -> "vssadmin delete shadows".
func Normalize(cmd string) string {
	r := strings.NewReplacer("^", "", `"`, "", "'", "", "`", "")
	s := strings.ToLower(r.Replace(cmd))
	return strings.TrimSpace(spaceRun.ReplaceAllString(s, " "))
}

// MatchCommandLine evalúa una línea de comandos. image es la ruta o el
// nombre del ejecutable (puede venir vacío).
func MatchCommandLine(image, cmdline string) (Match, bool) {
	n := Normalize(cmdline)
	if n == "" {
		return Match{}, false
	}
	// Si la imagen es vssadmin/wmic/bcdedit/wbadmin pero la línea de
	// comandos no la nombra (CreateProcess con lpApplicationName), la
	// anteponemos para que los patrones apliquen igual.
	img := strings.ToLower(image)
	if i := strings.LastIndexAny(img, `\/`); i >= 0 {
		img = img[i+1:]
	}
	img = strings.TrimSuffix(img, ".exe")
	switch img {
	case "vssadmin", "wmic", "bcdedit", "wbadmin":
		if !strings.Contains(n, img) {
			n = img + " " + n
		}
	}
	if m, ok := matchNormalized(n); ok {
		return m, true
	}
	// PowerShell -EncodedCommand: base64 de UTF-16LE.
	if strings.Contains(n, "powershell") || strings.Contains(n, "pwsh") || img == "powershell" || img == "pwsh" {
		if sub := reEncoded.FindStringSubmatch(n); sub != nil {
			// Normalize bajó a minúscula el base64: se decodifica sobre el
			// original, buscando el mismo token sin importar mayúsculas.
			if dec, ok := decodeEncodedCommand(cmdline, sub[1]); ok {
				if m, ok := matchNormalized(Normalize(dec)); ok {
					m.Rule += "_encoded"
					return m, true
				}
			}
		}
	}
	return Match{}, false
}

func matchNormalized(n string) (Match, bool) {
	switch {
	case reVssDelete.MatchString(n):
		return Match{Type: shieldv1.SigShadowCopyDeleteCmd, Rule: "vssadmin_delete_shadows"}, true
	case reVssResize.MatchString(n) && smallShadowStorage(n):
		return Match{Type: shieldv1.SigShadowCopyDeleteCmd, Rule: "vssadmin_resize_shadowstorage"}, true
	case reWmicShadowDel.MatchString(n):
		return Match{Type: shieldv1.SigShadowCopyDeleteCmd, Rule: "wmic_shadowcopy_delete"}, true
	case reShadowClass.MatchString(n) && reShadowDelVerb.MatchString(n):
		return Match{Type: shieldv1.SigShadowCopyDeleteCmd, Rule: "powershell_win32_shadowcopy_delete"}, true
	case reBcdRecovery.MatchString(n):
		return Match{Type: shieldv1.SigBcdeditRecoveryDisabled, Rule: "bcdedit_recoveryenabled_no"}, true
	case reBcdBootStatus.MatchString(n):
		return Match{Type: shieldv1.SigBcdeditRecoveryDisabled, Rule: "bcdedit_bootstatuspolicy_ignoreallfailures"}, true
	case reWbadminDelete.MatchString(n):
		return Match{Type: shieldv1.SigBackupCatalogDeleteCmd, Rule: "wbadmin_delete"}, true
	}
	return Match{}, false
}

// smallShadowStorage informa si el /maxsize pedido es chico (el truco de
// achicar el almacenamiento para que Windows borre las copias). Umbral: 1 GB
// o 1 %. Sin /maxsize o "unbounded" no cuenta.
func smallShadowStorage(n string) bool {
	m := reMaxSize.FindStringSubmatch(n)
	if m == nil {
		return false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return false
	}
	switch m[2] {
	case "%":
		return v <= 1
	case "", "b":
		return v <= 1<<30
	case "kb":
		return v <= 1<<20
	case "mb":
		return v <= 1024
	case "gb":
		return v <= 1
	}
	return false
}

// decodeEncodedCommand busca token (en minúscula) dentro del original para
// recuperar las mayúsculas del base64 y lo decodifica como UTF-16LE.
func decodeEncodedCommand(original, lowerToken string) (string, bool) {
	low := strings.ToLower(original)
	i := strings.Index(low, lowerToken)
	if i < 0 {
		return "", false
	}
	tok := original[i : i+len(lowerToken)]
	raw, err := base64.StdEncoding.DecodeString(tok)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(tok, "="))
		if err != nil {
			return "", false
		}
	}
	if len(raw)%2 == 1 {
		raw = raw[:len(raw)-1]
	}
	u := make([]uint16, len(raw)/2)
	for j := range u {
		u[j] = uint16(raw[2*j]) | uint16(raw[2*j+1])<<8
	}
	return string(utf16.Decode(u)), true
}

var (
	reSvcStop = regexp.MustCompile(`\b(?:net1?(?:\.exe)?\s+stop|sc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:stop|config)|stop-service(?:\s+-name)?|set-service(?:\s+-name)?|taskkill.*?/im)\s+([a-z0-9_.$\-*]+)`)
)

// ServiceTargets devuelve los servicios que una línea de comandos detiene o
// reconfigura (net stop, sc stop/config, Stop-Service, Set-Service). Se usa
// para atribuir un PID a los eventos del SCM, que no lo traen.
func ServiceTargets(cmdline string) []string {
	n := Normalize(cmdline)
	var out []string
	for _, m := range reSvcStop.FindAllStringSubmatch(n, -1) {
		out = append(out, m[1])
	}
	return out
}
