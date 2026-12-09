package domain

import (
	"sort"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// PolicyDerived son las partes de la política que salen de Postgres y de la
// configuración, no de lo que edita el usuario en PUT /policy.
type PolicyDerived struct {
	Allowlist        []shieldv1.AllowlistEntry
	Protected        []string // ids de hosts marcados `protegido`
	ServerIPs        []string // SHIELD_PUBLIC_IPS
	HeartbeatSeconds int
}

// ComposePolicy arma la versión `version` a partir de la configuración base
// (modo, respuesta, umbrales, pesos, decaimiento, canarios, mgmt_ips,
// killswitch_epoch) y de lo derivado. El resultado no tiene alias con base.
func ComposePolicy(base shieldv1.Policy, d PolicyDerived, version int64, change *shieldv1.PolicyChange) shieldv1.Policy {
	p := shieldv1.Policy{
		Version:          version,
		Mode:             base.Mode,
		Response:         base.Response,
		Thresholds:       base.Thresholds,
		Weights:          make(map[string]shieldv1.Weight, len(base.Weights)),
		Decay:            base.Decay,
		Allowlist:        append([]shieldv1.AllowlistEntry{}, d.Allowlist...),
		Canaries:         shieldv1.CanaryPolicy{Enabled: base.Canaries.Enabled, Locations: append([]string{}, base.Canaries.Locations...), RotateDays: base.Canaries.RotateDays},
		HostOverrides:    shieldv1.HostOverrides{Protected: append([]string{}, d.Protected...)},
		ServerIPs:        append([]string{}, d.ServerIPs...),
		MgmtIPs:          append([]string{}, base.MgmtIPs...),
		HeartbeatSeconds: d.HeartbeatSeconds,
		KillswitchEpoch:  base.KillswitchEpoch,
		Change:           change,
	}
	for k, w := range base.Weights {
		p.Weights[k] = w
	}
	sort.Strings(p.HostOverrides.Protected)
	sort.Slice(p.Allowlist, func(i, j int) bool { return p.Allowlist[i].ID < p.Allowlist[j].ID })
	return p
}

// CheckE1 rechaza lo que la Entrega 1 (solo sombra) no permite: modo enforce
// y respuesta automática.
func CheckE1(p shieldv1.Policy) error {
	if p.Mode == shieldv1.ModeEnforce {
		return &Error{Code: CodeE1NotAllowed, Message: "la Entrega 1 solo admite modo sombra (mode=shadow)"}
	}
	if p.Response.AutoEnabled {
		return &Error{Code: CodeE1NotAllowed, Message: "la Entrega 1 no permite activar la respuesta automática (response.auto_enabled)"}
	}
	return nil
}

// TenantKID arma el kid de una clave de tenant: tenant-<8 primeros>-<aaaa-mm>.
func TenantKID(tenantID string, t time.Time) string {
	short := tenantID
	if len(short) > 8 {
		short = short[:8]
	}
	return "tenant-" + short + "-" + t.UTC().Format("2006-01")
}

// ActiveAllowlist filtra las entradas vencidas en now.
func ActiveAllowlist(entries []shieldv1.AllowlistEntry, now time.Time) []shieldv1.AllowlistEntry {
	out := make([]shieldv1.AllowlistEntry, 0, len(entries))
	for _, e := range entries {
		if e.ExpiresAt != nil && !now.Before(*e.ExpiresAt) {
			continue
		}
		out = append(out, e)
	}
	return out
}
