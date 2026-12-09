// Package policyguard contiene los límites seguros de la política (design
// §18.2) y la clasificación de cambios que reducen protección (§18.1).
//
// Los límites se compilan en el binario del agente: el servidor no los puede
// cambiar. El servidor usa el mismo paquete para avisar antes de firmar.
// Solo stdlib + los tipos de contrato.
package policyguard

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Límites embebidos. Son valores INICIALES (decisión del CISO): se calibran
// con los datos de sombra antes de E2.
const (
	HighMin          = 60
	HighMax          = 85
	CriticalMin      = 85
	CriticalMax      = 98
	MinLevelGap      = 10
	HalfLifeMinSec   = 15
	HalfLifeMaxSec   = 300
	WindowMinSec     = 60
	WindowMaxSec     = 900
	MaxIPEntries     = 16
	MaxIPv4Prefix    = 24 // más amplio que /24 se rechaza
	MaxIPv6Prefix    = 64 // más amplio que /64 se rechaza
	HeartbeatMinSec  = 5
	HeartbeatMaxSec  = 300
	MaxAllowlistSize = 5000
)

// Violation es una regla violada. El agente rechaza la política ENTERA.
type Violation struct {
	Rule    string `json:"rule"`
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (v Violation) String() string { return v.Rule + " (" + v.Field + "): " + v.Message }

// Reduction es un cambio que reduce protección (requiere cuatro ojos en E2).
type Reduction struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Rutas donde un firmante + ruta NO alcanza: el atacante escribe ahí sin admin.
var riskyPathMarkers = []string{
	`\temp\`, `\tmp\`, `\appdata\`, `\downloads\`, `\descargas\`,
	`%temp%`, `%tmp%`, `%appdata%`, `%localappdata%`, `%userprofile%`,
	`\users\`, `\programdata\`,
}

// Validate aplica todos los límites a p. Devuelve nil si p es aceptable.
func Validate(p shieldv1.Policy) []Violation {
	var vs []Violation
	add := func(rule, field, msg string, args ...any) {
		vs = append(vs, Violation{Rule: rule, Field: field, Message: fmt.Sprintf(msg, args...)})
	}

	// Modo
	if p.Mode != shieldv1.ModeShadow && p.Mode != shieldv1.ModeEnforce {
		add("mode", "mode", "modo %q inválido", p.Mode)
	}

	// Canarios: nunca se pueden apagar ni vaciar.
	if !p.Canaries.Enabled {
		add("canaries", "canaries.enabled", "los canarios no se pueden apagar por política")
	}
	if len(p.Canaries.Locations) == 0 {
		add("canaries", "canaries.locations", "la lista de ubicaciones de canarios no puede quedar vacía")
	}
	for _, l := range p.Canaries.Locations {
		if !contains(shieldv1.AllCanaryLocations, l) {
			add("canaries", "canaries.locations", "ubicación de canario desconocida %q", l)
		}
	}
	if p.Canaries.RotateDays < 1 || p.Canaries.RotateDays > 90 {
		add("canaries", "canaries.rotate_days", "rotate_days %d fuera de 1 a 90", p.Canaries.RotateDays)
	}

	// Umbrales
	t := p.Thresholds
	if t.High < HighMin || t.High > HighMax {
		add("thresholds", "thresholds.high", "high %d fuera de %d a %d", t.High, HighMin, HighMax)
	}
	if t.Critical < CriticalMin || t.Critical > CriticalMax {
		add("thresholds", "thresholds.critical", "critical %d fuera de %d a %d", t.Critical, CriticalMin, CriticalMax)
	}
	if t.Critical-t.High < MinLevelGap {
		add("thresholds", "thresholds", "critical menos high (%d) menor a %d", t.Critical-t.High, MinLevelGap)
	}

	// Pesos y topes (corroboración)
	keys := make([]string, 0, len(p.Weights))
	for k := range p.Weights {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w := p.Weights[k]
		base := shieldv1.SignalType(strings.SplitN(k, ":", 2)[0])
		if !base.Known() {
			add("weights", "weights."+k, "tipo de señal desconocido")
			continue
		}
		if !in01(w.Severity) || !in01(w.Confidence) || !in01(w.Cap) {
			add("weights", "weights."+k, "severidad, confianza y tope deben estar entre 0 y 1")
			continue
		}
		if base == shieldv1.SigCanaryModified {
			continue // disparo directo, no configurable
		}
		if int(w.Cap*100+0.5) >= t.Critical {
			add("caps", "weights."+k+".cap", "tope %.2f llega a Critical (%d): una señal sola no puede alcanzar Critical", w.Cap, t.Critical)
		}
	}

	// Decaimiento
	if p.Decay.HalfLifeSeconds < HalfLifeMinSec || p.Decay.HalfLifeSeconds > HalfLifeMaxSec {
		add("decay", "decay.half_life_seconds", "H %d fuera de %d a %d s", p.Decay.HalfLifeSeconds, HalfLifeMinSec, HalfLifeMaxSec)
	}
	if p.Decay.WindowSeconds < WindowMinSec || p.Decay.WindowSeconds > WindowMaxSec {
		add("decay", "decay.window_seconds", "W %d fuera de %d a %d s", p.Decay.WindowSeconds, WindowMinSec, WindowMaxSec)
	}

	// Allowlist
	if len(p.Allowlist) > MaxAllowlistSize {
		add("allowlist", "allowlist", "más de %d entradas", MaxAllowlistSize)
	}
	for i, e := range p.Allowlist {
		f := fmt.Sprintf("allowlist[%d]", i)
		switch e.Kind {
		case shieldv1.AllowSHA256:
			h := strings.ToLower(strings.TrimSpace(e.SHA256))
			if !sha256Re.MatchString(h) || h == strings.Repeat("0", 64) {
				add("allowlist", f+".sha256", "SHA-256 inválido o comodín")
			}
		case shieldv1.AllowSigner:
			s := strings.TrimSpace(e.Signer)
			if s == "" || strings.ContainsAny(s, "*?") {
				add("allowlist", f+".signer", "firmante vacío o comodín")
			}
			pp := strings.TrimSpace(e.PathPrefix)
			if pp == "" {
				add("allowlist", f+".path_prefix", "firmante sin ruta: hace falta firmante verificado + ruta")
			} else if strings.ContainsAny(pp, "*?") {
				add("allowlist", f+".path_prefix", "ruta con comodín")
			} else if risky(pp) {
				add("allowlist", f+".path_prefix", "ruta %q en una carpeta escribible por usuarios (TEMP, AppData, Descargas, perfil)", pp)
			} else if !looksAbsoluteWindowsPath(pp) {
				add("allowlist", f+".path_prefix", "ruta %q no es absoluta", pp)
			}
		default:
			add("allowlist", f+".kind", "tipo %q inválido: solo sha256 o signer (la ruta sola no se acepta)", e.Kind)
		}
	}

	// IPs
	vs = append(vs, validateIPs("server_ips", p.ServerIPs)...)
	vs = append(vs, validateIPs("mgmt_ips", p.MgmtIPs)...)

	if p.HeartbeatSeconds < HeartbeatMinSec || p.HeartbeatSeconds > HeartbeatMaxSec {
		add("heartbeat", "heartbeat_seconds", "heartbeat %d fuera de %d a %d s", p.HeartbeatSeconds, HeartbeatMinSec, HeartbeatMaxSec)
	}
	return vs
}

func validateIPs(field string, list []string) []Violation {
	var vs []Violation
	if len(list) > MaxIPEntries {
		vs = append(vs, Violation{Rule: field, Field: field, Message: fmt.Sprintf("más de %d entradas", MaxIPEntries)})
	}
	for i, s := range list {
		f := fmt.Sprintf("%s[%d]", field, i)
		pfx, err := ParsePrefix(s)
		if err != nil {
			vs = append(vs, Violation{Rule: field, Field: f, Message: fmt.Sprintf("%q no es una IP ni un prefijo", s)})
			continue
		}
		if pfx.Addr().Is4() && pfx.Bits() < MaxIPv4Prefix {
			vs = append(vs, Violation{Rule: field, Field: f, Message: fmt.Sprintf("%s es más amplio que /%d", s, MaxIPv4Prefix)})
		}
		if pfx.Addr().Is6() && pfx.Bits() < MaxIPv6Prefix {
			vs = append(vs, Violation{Rule: field, Field: f, Message: fmt.Sprintf("%s es más amplio que /%d", s, MaxIPv6Prefix)})
		}
	}
	return vs
}

// ParsePrefix acepta una IP suelta (como /32 o /128) o un prefijo CIDR.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Classify devuelve los cambios de oldP a newP que reducen protección (§18.1).
func Classify(oldP, newP shieldv1.Policy) []Reduction {
	var rs []Reduction
	add := func(rule, msg string, args ...any) {
		rs = append(rs, Reduction{Rule: rule, Detail: fmt.Sprintf(msg, args...)})
	}

	// Allowlist: alta o ampliación.
	oldSet := map[string]bool{}
	for _, e := range oldP.Allowlist {
		oldSet[allowKey(e)] = true
	}
	for _, e := range newP.Allowlist {
		if !oldSet[allowKey(e)] {
			add("allowlist", "alta o ampliación de allowlist: %s", describeAllow(e))
		}
	}

	if newP.Thresholds.High > oldP.Thresholds.High {
		add("thresholds", "sube high de %d a %d", oldP.Thresholds.High, newP.Thresholds.High)
	}
	if newP.Thresholds.Critical > oldP.Thresholds.Critical {
		add("thresholds", "sube critical de %d a %d", oldP.Thresholds.Critical, newP.Thresholds.Critical)
	}

	keys := map[string]bool{}
	for k := range oldP.Weights {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		ow := oldP.Weights[k]
		nw, ok := newP.Weights[k]
		if !ok {
			add("weights", "se quita el peso de %s", k)
			continue
		}
		if nw.Severity < ow.Severity {
			add("weights", "baja la severidad de %s de %.2f a %.2f", k, ow.Severity, nw.Severity)
		}
		if nw.Confidence < ow.Confidence {
			add("weights", "baja la confianza de %s de %.2f a %.2f", k, ow.Confidence, nw.Confidence)
		}
		if nw.Cap < ow.Cap {
			add("weights", "baja el tope de %s de %.2f a %.2f", k, ow.Cap, nw.Cap)
		}
	}

	if newP.Decay.HalfLifeSeconds < oldP.Decay.HalfLifeSeconds {
		add("decay", "acorta H de %d a %d s", oldP.Decay.HalfLifeSeconds, newP.Decay.HalfLifeSeconds)
	}
	if newP.Decay.WindowSeconds < oldP.Decay.WindowSeconds {
		add("decay", "acorta W de %d a %d s", oldP.Decay.WindowSeconds, newP.Decay.WindowSeconds)
	}

	for _, l := range oldP.Canaries.Locations {
		if !contains(newP.Canaries.Locations, l) {
			add("canaries", "se quita la ubicación de canarios %s", l)
		}
	}
	if oldP.Canaries.Enabled && !newP.Canaries.Enabled {
		add("canaries", "se apagan los canarios")
	}

	if oldP.Mode == shieldv1.ModeEnforce && newP.Mode == shieldv1.ModeShadow {
		add("mode", "pasa de enforce a shadow")
	}
	if oldP.Response.AutoEnabled && !newP.Response.AutoEnabled {
		add("response", "apaga la respuesta automática")
	}

	for _, id := range newP.HostOverrides.Protected {
		if !contains(oldP.HostOverrides.Protected, id) {
			add("protected", "marca el host %s como protegido (apaga su aislamiento total automático)", id)
		}
	}
	for _, ip := range newP.MgmtIPs {
		if !contains(oldP.MgmtIPs, ip) {
			add("mgmt_ips", "agrega %s a mgmt_ips (abre un hueco en el aislamiento)", ip)
		}
	}
	return rs
}

func allowKey(e shieldv1.AllowlistEntry) string {
	return strings.Join([]string{
		string(e.Kind), strings.ToLower(e.SHA256), e.Signer,
		strings.ToLower(e.PathPrefix), e.HostID,
	}, "|")
}

func describeAllow(e shieldv1.AllowlistEntry) string {
	scope := "todo el tenant"
	if e.HostID != "" {
		scope = "host " + e.HostID
	}
	if e.Kind == shieldv1.AllowSHA256 {
		return "sha256 " + e.SHA256 + " en " + scope
	}
	return "firmante " + e.Signer + " en " + e.PathPrefix + " (" + scope + ")"
}

func risky(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	if !strings.HasSuffix(p, `\`) {
		p += `\`
	}
	for _, m := range riskyPathMarkers {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

func looksAbsoluteWindowsPath(p string) bool {
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		c := p[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return strings.HasPrefix(p, `\\`)
}

func in01(f float64) bool { return f >= 0 && f <= 1 }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
