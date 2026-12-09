package policyguard

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

func hasRule(vs []Violation, rule string) bool {
	for _, v := range vs {
		if v.Rule == rule {
			return true
		}
	}
	return false
}

func TestDefaultPolicyIsValid(t *testing.T) {
	if vs := Validate(shieldv1.DefaultPolicy()); len(vs) != 0 {
		t.Fatalf("la política por defecto debe ser válida: %v", vs)
	}
}

func TestValidateRules(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(p *shieldv1.Policy)
		rule   string
	}{
		{"canarios apagados", func(p *shieldv1.Policy) { p.Canaries.Enabled = false }, "canaries"},
		{"canarios sin ubicaciones", func(p *shieldv1.Policy) { p.Canaries.Locations = nil }, "canaries"},
		{"ubicación desconocida", func(p *shieldv1.Policy) { p.Canaries.Locations = []string{"onedrive"} }, "canaries"},
		{"high bajo", func(p *shieldv1.Policy) { p.Thresholds.High = 50 }, "thresholds"},
		{"high alto", func(p *shieldv1.Policy) { p.Thresholds.High = 86; p.Thresholds.Critical = 98 }, "thresholds"},
		{"critical alto", func(p *shieldv1.Policy) { p.Thresholds.Critical = 99 }, "thresholds"},
		{"brecha chica", func(p *shieldv1.Policy) { p.Thresholds.High = 80; p.Thresholds.Critical = 88 }, "thresholds"},
		{"tope llega a critical", func(p *shieldv1.Policy) {
			w := p.Weights[string(shieldv1.SigMassFileModification)]
			w.Cap = 0.95
			p.Weights[string(shieldv1.SigMassFileModification)] = w
		}, "caps"},
		{"peso fuera de rango", func(p *shieldv1.Policy) {
			p.Weights[string(shieldv1.SigAgentTamper)] = shieldv1.Weight{Severity: 1.5, Confidence: 1, Cap: 0.5}
		}, "weights"},
		{"peso desconocido", func(p *shieldv1.Policy) { p.Weights["nuevo"] = shieldv1.Weight{} }, "weights"},
		{"H corto", func(p *shieldv1.Policy) { p.Decay.HalfLifeSeconds = 5 }, "decay"},
		{"W largo", func(p *shieldv1.Policy) { p.Decay.WindowSeconds = 3600 }, "decay"},
		{"allowlist solo ruta", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{Kind: "path", PathPrefix: `C:\Program Files\X`}}
		}, "allowlist"},
		{"allowlist sha comodín", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{Kind: shieldv1.AllowSHA256, SHA256: "*"}}
		}, "allowlist"},
		{"allowlist firmante en TEMP", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{Kind: shieldv1.AllowSigner, Signer: "CN=Acme", PathPrefix: `C:\Users\ana\AppData\Local\Temp`}}
		}, "allowlist"},
		{"allowlist firmante sin ruta", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{Kind: shieldv1.AllowSigner, Signer: "CN=Acme"}}
		}, "allowlist"},
		{"allowlist firmante comodín", func(p *shieldv1.Policy) {
			p.Allowlist = []shieldv1.AllowlistEntry{{Kind: shieldv1.AllowSigner, Signer: "*", PathPrefix: `C:\Program Files\Acme`}}
		}, "allowlist"},
		{"mgmt_ips amplio", func(p *shieldv1.Policy) { p.MgmtIPs = []string{"10.0.0.0/8"} }, "mgmt_ips"},
		{"server_ips v6 amplio", func(p *shieldv1.Policy) { p.ServerIPs = []string{"2001:db8::/32"} }, "server_ips"},
		{"mgmt_ips demasiadas", func(p *shieldv1.Policy) {
			for i := 0; i < 17; i++ {
				p.MgmtIPs = append(p.MgmtIPs, "192.0.2.1")
			}
		}, "mgmt_ips"},
		{"ip inválida", func(p *shieldv1.Policy) { p.ServerIPs = []string{"servidor"} }, "server_ips"},
		{"modo inválido", func(p *shieldv1.Policy) { p.Mode = "panic" }, "mode"},
		{"heartbeat", func(p *shieldv1.Policy) { p.HeartbeatSeconds = 1 }, "heartbeat"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := shieldv1.DefaultPolicy()
			c.mutate(&p)
			vs := Validate(p)
			if !hasRule(vs, c.rule) {
				t.Fatalf("esperaba violación %q, obtuve %v", c.rule, vs)
			}
		})
	}
}

func TestValidateAcceptsGoodAllowlist(t *testing.T) {
	p := shieldv1.DefaultPolicy()
	p.Allowlist = []shieldv1.AllowlistEntry{
		{Kind: shieldv1.AllowSHA256, SHA256: strings.Repeat("ab", 32), Reason: "backup"},
		{Kind: shieldv1.AllowSigner, Signer: "CN=Veeam Software Group GmbH", PathPrefix: `C:\Program Files\Veeam`, Reason: "backup"},
	}
	p.MgmtIPs = []string{"192.0.2.10", "198.51.100.0/24", "2001:db8::/64"}
	if vs := Validate(p); len(vs) != 0 {
		t.Fatalf("no esperaba violaciones: %v", vs)
	}
}

func TestClassify(t *testing.T) {
	base := shieldv1.DefaultPolicy()
	cases := []struct {
		name   string
		mutate func(p *shieldv1.Policy)
		rule   string // "" = no reduce
	}{
		{"alta allowlist", func(p *shieldv1.Policy) {
			p.Allowlist = append(p.Allowlist, shieldv1.AllowlistEntry{Kind: shieldv1.AllowSHA256, SHA256: strings.Repeat("cd", 32)})
		}, "allowlist"},
		{"sube high", func(p *shieldv1.Policy) { p.Thresholds.High = 75 }, "thresholds"},
		{"baja high no reduce", func(p *shieldv1.Policy) { p.Thresholds.High = 65 }, ""},
		{"baja tope", func(p *shieldv1.Policy) {
			w := p.Weights[string(shieldv1.SigAgentTamper)]
			w.Cap = 0.5
			p.Weights[string(shieldv1.SigAgentTamper)] = w
		}, "weights"},
		{"acorta H", func(p *shieldv1.Policy) { p.Decay.HalfLifeSeconds = 30 }, "decay"},
		{"quita canario", func(p *shieldv1.Policy) { p.Canaries.Locations = p.Canaries.Locations[1:] }, "canaries"},
		{"protegido", func(p *shieldv1.Policy) { p.HostOverrides.Protected = []string{"agent-1"} }, "protected"},
		{"mgmt ip", func(p *shieldv1.Policy) { p.MgmtIPs = []string{"192.0.2.1"} }, "mgmt_ips"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := clone(base)
			c.mutate(&n)
			rs := Classify(base, n)
			if c.rule == "" {
				if len(rs) != 0 {
					t.Fatalf("no esperaba reducciones: %v", rs)
				}
				return
			}
			found := false
			for _, r := range rs {
				if r.Rule == c.rule {
					found = true
				}
			}
			if !found {
				t.Fatalf("esperaba reducción %q, obtuve %v", c.rule, rs)
			}
		})
	}
	enf := clone(base)
	enf.Mode = shieldv1.ModeEnforce
	enf.Response.AutoEnabled = true
	rs := Classify(enf, base)
	if len(rs) < 2 {
		t.Fatalf("enforce->shadow y auto off deben reducir: %v", rs)
	}
}

func clone(p shieldv1.Policy) shieldv1.Policy {
	b, _ := json.Marshal(p)
	var out shieldv1.Policy
	_ = json.Unmarshal(b, &out)
	return out
}

func FuzzValidate(f *testing.F) {
	b, _ := json.Marshal(shieldv1.DefaultPolicy())
	f.Add(b)
	f.Add([]byte(`{"mode":"shadow","thresholds":{"high":70,"critical":90}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var p shieldv1.Policy
		if json.Unmarshal(data, &p) != nil {
			return
		}
		_ = Validate(p) // no debe entrar en pánico
		_ = Classify(shieldv1.DefaultPolicy(), p)
	})
}
