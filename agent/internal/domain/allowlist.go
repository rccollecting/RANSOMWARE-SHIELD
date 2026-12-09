package domain

import (
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// DetailSignerVerified es la clave de Detail con la que el enriquecedor
// puede marcar explícitamente que la firma Authenticode NO verificó
// ("false"). Convención con el enriquecedor: Signal.Signer solo se completa
// con el sujeto de una firma VERIFICADA (ports.SignerInfo.Verified).
const DetailSignerVerified = "signer_verified"

// MatchAllowlist decide si la señal viene de un proceso permitido (design
// §4.3): por SHA-256 de la imagen, o por firmante Authenticode VERIFICADO +
// prefijo de ruta. La ruta sola nunca alcanza, aunque la política venga
// firmada. Alcance: HostID vacío = todo el tenant; si no, solo ese agente.
// Una entrada vencida no permite nada.
func MatchAllowlist(list []shieldv1.AllowlistEntry, hostID string, s shieldv1.Signal, now time.Time) (shieldv1.AllowlistEntry, bool) {
	for _, e := range list {
		if e.HostID != "" && !strings.EqualFold(strings.TrimSpace(e.HostID), hostID) {
			continue
		}
		if e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
			continue
		}
		switch e.Kind {
		case shieldv1.AllowSHA256:
			want := normHash(e.SHA256)
			if !validHash(want) {
				continue
			}
			if normHash(s.ImageSHA256) == want {
				return e, true
			}
		case shieldv1.AllowSigner:
			signer := strings.TrimSpace(e.Signer)
			if signer == "" || strings.ContainsAny(signer, "*?") {
				continue
			}
			if !SignerVerified(s) || !strings.EqualFold(signer, strings.TrimSpace(s.Signer)) {
				continue
			}
			if PathHasPrefix(s.Image, e.PathPrefix) {
				return e, true
			}
		default:
			// Cualquier otro criterio (por ejemplo "path") no permite nada.
		}
	}
	return shieldv1.AllowlistEntry{}, false
}

// SignerVerified informa si la señal trae un firmante verificado.
func SignerVerified(s shieldv1.Signal) bool {
	if strings.TrimSpace(s.Signer) == "" {
		return false
	}
	return !strings.EqualFold(s.Detail[DetailSignerVerified], "false")
}

// PathHasPrefix compara rutas Windows sin distinguir mayúsculas y respetando
// el límite de carpeta: `C:\Program Files\Veeam` NO cubre
// `C:\Program Files\VeeamEvil\x.exe`. Rechaza rutas relativas, vacías o con
// segmentos `.` o `..` (evita `C:\Program Files\Veeam\..\..\Users\x.exe`).
func PathHasPrefix(image, prefix string) bool {
	img, ok := normPath(image)
	if !ok {
		return false
	}
	pre, ok := normPath(prefix)
	if !ok {
		return false
	}
	pre = strings.TrimRight(pre, `\`)
	if pre == "" || len(pre) < 2 {
		return false
	}
	return img == pre || strings.HasPrefix(img, pre+`\`)
}

func normPath(p string) (string, bool) {
	p = strings.TrimSpace(strings.ReplaceAll(p, "/", `\`))
	low := strings.ToLower(p)
	for _, pfx := range []string{`\\?\unc\`, `\??\unc\`} {
		if strings.HasPrefix(low, pfx) {
			low = `\\` + low[len(pfx):]
		}
	}
	for _, pfx := range []string{`\\?\`, `\??\`} {
		if strings.HasPrefix(low, pfx) {
			low = low[len(pfx):]
		}
	}
	absDrive := len(low) >= 3 && low[1] == ':' && low[2] == '\\' && low[0] >= 'a' && low[0] <= 'z'
	absUNC := strings.HasPrefix(low, `\\`) && len(low) > 2
	if !absDrive && !absUNC {
		return "", false
	}
	start := 3
	if absUNC {
		start = 2
	}
	for _, seg := range strings.Split(low[start:], `\`) {
		if seg == "." || seg == ".." {
			return "", false
		}
	}
	return low, true
}

func normHash(h string) string { return strings.ToLower(strings.TrimSpace(h)) }

func validHash(h string) bool {
	if len(h) != 64 || h == strings.Repeat("0", 64) {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
