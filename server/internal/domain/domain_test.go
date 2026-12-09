package domain

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func decision(level shieldv1.Level, score int, actions ...shieldv1.ActionKind) shieldv1.Decision {
	d := shieldv1.Decision{ID: "d1", TS: t0, Level: level, PrevLevel: shieldv1.LevelNone, Score: score, Mode: shieldv1.ModeShadow}
	for _, a := range actions {
		d.Actions = append(d.Actions, shieldv1.Action{Kind: a, WouldHave: true})
	}
	return d
}

func TestIncidentOpensOnlyOnHighOrCritical(t *testing.T) {
	for l, want := range map[shieldv1.Level]bool{shieldv1.LevelNone: false, shieldv1.LevelMedium: false, shieldv1.LevelHigh: true, shieldv1.LevelCritical: true} {
		if OpensIncident(l) != want {
			t.Errorf("OpensIncident(%s) = %v", l, !want)
		}
	}
}

func TestNewIncidentFromShadowDecision(t *testing.T) {
	d := decision(shieldv1.LevelCritical, 92, shieldv1.ActionRequestApproval, shieldv1.ActionKillProcess, shieldv1.ActionCutSMB, shieldv1.ActionIsolateFull)
	inc := NewIncidentFromDecision("t", "h", "PC-01", d, t0)
	if inc.Status != StatusOpen || !inc.Shadow || inc.Level != shieldv1.LevelCritical || inc.MaxScore != 92 {
		t.Fatalf("incidente inesperado: %+v", inc)
	}
	for _, want := range []string{"PC-01", "modo sombra", "habría", "aislado el host"} {
		if !strings.Contains(inc.Title, want) {
			t.Errorf("el título %q no dice %q", inc.Title, want)
		}
	}
}

func TestSecondDecisionUpdatesSameIncident(t *testing.T) {
	inc := NewIncidentFromDecision("t", "h", "PC-01", decision(shieldv1.LevelHigh, 70, shieldv1.ActionKillProcess), t0)
	if ApplyDecision(&inc, decision(shieldv1.LevelHigh, 75), t0.Add(time.Minute)) {
		t.Error("mismo nivel no debería contar como cambio de nivel")
	}
	if !ApplyDecision(&inc, decision(shieldv1.LevelCritical, 91, shieldv1.ActionIsolateFull), t0.Add(2*time.Minute)) {
		t.Error("subir a critical debería cambiar el nivel")
	}
	if ApplyDecision(&inc, decision(shieldv1.LevelMedium, 40), t0.Add(3*time.Minute)) {
		t.Error("una decisión menor no baja el nivel")
	}
	if inc.Level != shieldv1.LevelCritical || inc.MaxScore != 91 || len(inc.WouldHave) != 2 {
		t.Fatalf("incidente inesperado: %+v", inc)
	}
}

func TestManualTransitions(t *testing.T) {
	inc := NewIncidentFromDecision("t", "h", "PC", decision(shieldv1.LevelHigh, 70), t0)
	if err := ManualTransition(&inc, StatusContained, t0); err == nil {
		t.Error("contained no se puede fijar a mano en E1")
	}
	if err := ManualTransition(&inc, StatusOpen, t0); err == nil {
		t.Error("open → open debería ser conflicto")
	}
	if err := ManualTransition(&inc, StatusFalsePositive, t0); err != nil || inc.ClosedAt == nil {
		t.Fatalf("open → false_positive: %v %+v", err, inc)
	}
	if err := ManualTransition(&inc, StatusResolved, t0); err == nil {
		t.Error("false_positive → resolved no está permitido")
	}
	if err := ManualTransition(&inc, StatusOpen, t0); err != nil || inc.ClosedAt != nil {
		t.Fatalf("reabrir: %v", err)
	}
	if err := ManualTransition(&inc, StatusResolved, t0); err != nil || inc.Status.IsActive() {
		t.Fatalf("resolver: %v", err)
	}
	if e, ok := AsError(ManualTransition(&inc, "bogus", t0)); !ok || e.Code != CodeValidation {
		t.Error("estado desconocido debería ser validation")
	}
}

// Vectores del RFC 6238 (SHA1, 8 dígitos, secreto ASCII "12345678901234567890").
func TestTOTPRFC6238(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for ts, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130"} {
		got, err := TOTPCode(secret, ts/TOTPPeriod, 8)
		if err != nil || got != want {
			t.Errorf("t=%d: %q, want %q (%v)", ts, got, want, err)
		}
	}
}

func TestVerifyTOTPWindowAndReuse(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_800_000_000, 0)
	step := TOTPStep(now)
	code, _ := TOTPCode(secret, step, TOTPDigits)
	got, ok := VerifyTOTP(secret, code, now, 0)
	if !ok || got != step {
		t.Fatalf("código vigente rechazado")
	}
	if _, ok := VerifyTOTP(secret, code, now, got); ok {
		t.Error("el mismo código no se puede reusar")
	}
	prev, _ := TOTPCode(secret, step-1, TOTPDigits)
	if _, ok := VerifyTOTP(secret, prev, now, 0); !ok {
		t.Error("±1 paso debería aceptarse")
	}
	old, _ := TOTPCode(secret, step-3, TOTPDigits)
	if _, ok := VerifyTOTP(secret, old, now, 0); ok {
		t.Error("un código de hace 90 s no debería aceptarse")
	}
	for _, bad := range []string{"", "12345", "abcdef", "1234567"} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Errorf("%q aceptado", bad)
		}
	}
	if !strings.HasPrefix(TOTPURL(secret, "a@b.c"), "otpauth://totp/") {
		t.Error("URL otpauth inválida")
	}
}

func TestAuditChain(t *testing.T) {
	var entries []AuditEntry
	prevSeq, prevHash := int64(0), GenesisHash
	for i := 0; i < 5; i++ {
		e := AuditEntry{TenantID: "t", TS: t0.Add(time.Duration(i) * time.Second), Actor: "a@b.c", Action: "x", Payload: []byte(`{"i":1}`)}
		e.Seal(prevSeq, prevHash)
		entries = append(entries, e)
		prevSeq, prevHash = e.Seq, e.Hash
	}
	if i := VerifyAuditChain(entries); i != -1 {
		t.Fatalf("cadena válida rota en %d", i)
	}
	entries[2].Payload = []byte(`{"i":2}`)
	if i := VerifyAuditChain(entries); i != 2 {
		t.Fatalf("la alteración debería detectarse en 2, no en %d", i)
	}
}

func TestRolesAndHostOnline(t *testing.T) {
	if Can(RoleViewer, PermIncidentWrite) || !Can(RoleAnalyst, PermIncidentWrite) || Can(RoleApprover, PermPolicyChange) || !Can(RoleOwner, PermPolicyChange) {
		t.Error("matriz de permisos inesperada")
	}
	if Can(RolePlatformAdmin, PermPolicyChange) || !Can(RolePlatformAdmin, PermManageTenants) || Can(RoleOwner, PermManageTenants) {
		t.Error("platform_admin no debería tocar políticas de clientes")
	}
	seen := t0.Add(-44 * time.Second)
	h := Host{LastSeenAt: &seen}
	if !h.Online(t0, 15*time.Second) {
		t.Error("44 s < 3×15 s: en línea")
	}
	seen = t0.Add(-46 * time.Second)
	if h.Online(t0, 15*time.Second) {
		t.Error("46 s > 3×15 s: sin contacto")
	}
}

func TestComposePolicyAndE1(t *testing.T) {
	base := shieldv1.DefaultPolicy()
	base.Allowlist = []shieldv1.AllowlistEntry{{ID: "vieja"}}
	exp := t0.Add(-time.Hour)
	d := PolicyDerived{
		Allowlist:        ActiveAllowlist([]shieldv1.AllowlistEntry{{ID: "a"}, {ID: "b", ExpiresAt: &exp}}, t0),
		Protected:        []string{"h1"},
		ServerIPs:        []string{"203.0.113.10"},
		HeartbeatSeconds: 20,
	}
	p := ComposePolicy(base, d, 7, &shieldv1.PolicyChange{RequestedBy: "x"})
	if p.Version != 7 || len(p.Allowlist) != 1 || p.Allowlist[0].ID != "a" || p.HostOverrides.Protected[0] != "h1" ||
		p.ServerIPs[0] != "203.0.113.10" || p.HeartbeatSeconds != 20 {
		t.Fatalf("política compuesta inesperada: %+v", p)
	}
	if err := CheckE1(p); err != nil {
		t.Fatal(err)
	}
	p.Mode = shieldv1.ModeEnforce
	if e, ok := AsError(CheckE1(p)); !ok || e.Code != CodeE1NotAllowed {
		t.Error("enforce en E1 debería ser e1_not_allowed")
	}
	p.Mode = shieldv1.ModeShadow
	p.Response.AutoEnabled = true
	if e, ok := AsError(CheckE1(p)); !ok || e.Code != CodeE1NotAllowed {
		t.Error("auto_enabled en E1 debería ser e1_not_allowed")
	}
	if kid := TenantKID("0123456789abcdef", t0); kid != "tenant-01234567-2026-12" {
		t.Errorf("kid %q", kid)
	}
}

func TestIDs(t *testing.T) {
	id := NewID()
	if !IsUUID(id) || IsUUID("x") || IsUUID(strings.ToUpper(id)+"0") {
		t.Fatal("IsUUID")
	}
	if NewID() == id {
		t.Fatal("ids repetidos")
	}
}
