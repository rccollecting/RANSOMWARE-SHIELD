package domain

import (
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

const (
	veeamSigner = "CN=Veeam Software Group GmbH, O=Veeam Software Group GmbH, C=CH"
	veeamImage  = `C:\Program Files\Veeam\Endpoint Backup\Veeam.EndPoint.Service.exe`
	hashA       = "3f4a5b6c7d8e9f00112233445566778899aabbccddeeff00112233445566778f"
)

func TestMatchAllowlist(t *testing.T) {
	future := t0.Add(time.Hour)
	past := t0.Add(-time.Hour)
	bySigner := shieldv1.AllowlistEntry{ID: "s1", Kind: shieldv1.AllowSigner, Signer: veeamSigner, PathPrefix: `C:\Program Files\Veeam`}
	byHash := shieldv1.AllowlistEntry{ID: "h1", Kind: shieldv1.AllowSHA256, SHA256: strings.ToUpper(hashA)}

	veeam := shieldv1.Signal{Image: veeamImage, Signer: veeamSigner, ImageSHA256: "00"}
	cases := []struct {
		name  string
		entry shieldv1.AllowlistEntry
		host  string
		sig   shieldv1.Signal
		want  bool
	}{
		{"sha256 coincide (sin distinguir mayúsculas)", byHash, "a1", shieldv1.Signal{ImageSHA256: hashA}, true},
		{"sha256 distinto", byHash, "a1", shieldv1.Signal{ImageSHA256: strings.Repeat("b", 64)}, false},
		{"sha256 vacío en la señal", byHash, "a1", shieldv1.Signal{}, false},
		{"sha256 comodín (ceros) nunca", shieldv1.AllowlistEntry{Kind: shieldv1.AllowSHA256, SHA256: strings.Repeat("0", 64)}, "a1",
			shieldv1.Signal{ImageSHA256: strings.Repeat("0", 64)}, false},
		{"firmante verificado + ruta", bySigner, "a1", veeam, true},
		{"ruta en minúsculas y con barras /", bySigner, "a1",
			shieldv1.Signal{Image: `c:/program files/veeam/x.exe`, Signer: veeamSigner}, true},
		{"prefijo NT \\\\?\\", bySigner, "a1",
			shieldv1.Signal{Image: `\\?\C:\Program Files\Veeam\x.exe`, Signer: veeamSigner}, true},
		{"firmante sin verificar", bySigner, "a1",
			shieldv1.Signal{Image: veeamImage, Signer: veeamSigner, Detail: map[string]string{DetailSignerVerified: "false"}}, false},
		{"sin firmante (la ruta sola no alcanza)", bySigner, "a1", shieldv1.Signal{Image: veeamImage}, false},
		{"otro firmante en la misma ruta", bySigner, "a1", shieldv1.Signal{Image: veeamImage, Signer: "CN=Evil"}, false},
		{"límite de carpeta: VeeamEvil", bySigner, "a1",
			shieldv1.Signal{Image: `C:\Program Files\VeeamEvil\x.exe`, Signer: veeamSigner}, false},
		{"ruta con .. no se acepta", bySigner, "a1",
			shieldv1.Signal{Image: `C:\Program Files\Veeam\..\..\Users\u\x.exe`, Signer: veeamSigner}, false},
		{"ruta relativa no se acepta", bySigner, "a1", shieldv1.Signal{Image: `Veeam\x.exe`, Signer: veeamSigner}, false},
		{"el prefijo se compara contra image, nunca contra path", bySigner, "a1",
			shieldv1.Signal{Image: `C:\Users\u\Downloads\x.exe`, Signer: veeamSigner, Path: `C:\Program Files\Veeam\data.vbk`}, false},
		{"entrada de tipo path (la ruta sola) nunca", shieldv1.AllowlistEntry{Kind: "path", PathPrefix: `C:\Program Files\Veeam`}, "a1",
			shieldv1.Signal{Image: veeamImage, Signer: veeamSigner}, false},
		{"firmante comodín", shieldv1.AllowlistEntry{Kind: shieldv1.AllowSigner, Signer: "*", PathPrefix: `C:\`}, "a1",
			shieldv1.Signal{Image: veeamImage, Signer: "*"}, false},
		{"alcance de otro host", withHost(byHash, "a2"), "a1", shieldv1.Signal{ImageSHA256: hashA}, false},
		{"alcance de este host", withHost(byHash, "a1"), "a1", shieldv1.Signal{ImageSHA256: hashA}, true},
		{"vencida", withExpiry(byHash, past), "a1", shieldv1.Signal{ImageSHA256: hashA}, false},
		{"no vencida", withExpiry(byHash, future), "a1", shieldv1.Signal{ImageSHA256: hashA}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got := MatchAllowlist([]shieldv1.AllowlistEntry{c.entry}, c.host, c.sig, t0)
			if got != c.want {
				t.Fatalf("MatchAllowlist = %v, esperaba %v", got, c.want)
			}
		})
	}
}

func withHost(e shieldv1.AllowlistEntry, h string) shieldv1.AllowlistEntry { e.HostID = h; return e }
func withExpiry(e shieldv1.AllowlistEntry, t time.Time) shieldv1.AllowlistEntry {
	e.ExpiresAt = &t
	return e
}

// risk-scoring "Backup legítimo": el agente de backup permitido genera
// escrituras masivas y el score no cambia; la señal queda registrada (p=0).
func TestAllowedProcessDoesNotScore(t *testing.T) {
	p := shieldv1.DefaultPolicy()
	p.Allowlist = []shieldv1.AllowlistEntry{{ID: "veeam", Kind: shieldv1.AllowSigner, Signer: veeamSigner, PathPrefix: `C:\Program Files\Veeam`}}
	e := NewEngine(p, "a1")
	for i := 0; i < 20; i++ {
		s := shieldv1.Signal{TS: t0, Type: shieldv1.SigMassFileModification, PID: 77, Image: veeamImage, Signer: veeamSigner}
		a := e.Observe(s, t0)
		if a.Score != 0 || !a.Signal.Allowed || a.Signal.P != 0 || a.Signal.Detail["allowlist_id"] != "veeam" {
			t.Fatalf("proceso permitido sumó o no quedó marcado: score %d, señal %+v", a.Score, a.Signal)
		}
	}
	// endpoint-detection "Proceso allowlisted toca un canario": sin disparo.
	a := e.Observe(shieldv1.Signal{TS: t0, Type: shieldv1.SigCanaryModified, PID: 77, Image: veeamImage, Signer: veeamSigner}, t0)
	if a.Score != 0 || a.CanaryTrigger {
		t.Fatalf("canario de proceso permitido no debe disparar: %+v", a)
	}
}
