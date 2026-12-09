package app

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/contracts/policyguard"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

func envMap(m map[string]string) Getenv { return func(k string) string { return m[k] } }

func TestLoadConfigDefaultsAndRequire(t *testing.T) {
	c, err := LoadConfig(envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Env != EnvProduction || c.HeartbeatSeconds != 15 || c.APIListen != ":8080" || c.AgentListen != ":8081" ||
		c.AgentAuthMode != AgentAuthProxyHeader || c.DB.Name != "shield" || c.DB.OwnerUser != "shield_owner" || len(c.TrustedProxyCIDRs) != 2 {
		t.Fatalf("defaults inesperados: %+v", c)
	}
	err = c.Require(NeedDBApp, NeedMasterKey, NeedDomains)
	if err == nil {
		t.Fatal("faltan variables y Require no falló")
	}
	for _, v := range []string{"SHIELD_DB_HOST", "SHIELD_DB_APP_PASSWORD_FILE", "SHIELD_MASTER_KEY_FILE", "SHIELD_APP_DOMAIN", "SHIELD_AGENTS_DOMAIN"} {
		if !strings.Contains(err.Error(), v) {
			t.Errorf("el error no nombra %s: %v", v, err)
		}
	}
	c, _ = LoadConfig(envMap(map[string]string{"SHIELD_AGENT_AUTH_MODE": "direct-mtls"}))
	if err := c.Require(NeedAgentTLS); err == nil || !strings.Contains(err.Error(), "SHIELD_AGENT_TLS_CERT_FILE") {
		t.Fatalf("direct-mtls sin certificado: %v", err)
	}
	c, _ = LoadConfig(envMap(map[string]string{"SHIELD_AGENTS_URL": "https://agents.example.com/", "SHIELD_APP_DOMAIN": "app.example.com"}))
	if err := c.Require(NeedDomains); err != nil || c.EffectiveAgentsURL() != "https://agents.example.com" {
		t.Fatalf("SHIELD_AGENTS_URL reemplaza al dominio: %v %q", err, c.EffectiveAgentsURL())
	}
}

func TestLoadConfigInvalid(t *testing.T) {
	cases := map[string]map[string]string{
		"SHIELD_ENV":               {"SHIELD_ENV": "staging"},
		"SHIELD_DB_PORT":           {"SHIELD_DB_PORT": "99999"},
		"SHIELD_HEARTBEAT_SECONDS": {"SHIELD_HEARTBEAT_SECONDS": "1"},
		"SHIELD_AGENT_AUTH_MODE":   {"SHIELD_AGENT_AUTH_MODE": "none"},
		"SHIELD_PUBLIC_IPS":        {"SHIELD_PUBLIC_IPS": "no-es-ip"},
		"SHIELD_AGENTS_URL":        {"SHIELD_AGENTS_URL": "http://agents.example.com"},
		"SHIELD_API_LISTEN":        {"SHIELD_API_LISTEN": "8080"},
		"SHIELD_DB_SSLMODE":        {"SHIELD_DB_SSLMODE": "maybe"},
	}
	for name, env := range cases {
		if _, err := LoadConfig(envMap(env)); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s inválido no nombrado: %v", name, err)
		}
	}
	if _, err := LoadConfig(envMap(map[string]string{"SHIELD_PUBLIC_IPS": "10.0.0.0/8"})); err == nil {
		t.Error("un /8 en SHIELD_PUBLIC_IPS debería violar los límites de la política")
	}
	if _, err := LoadConfig(envMap(map[string]string{"SHIELD_PUBLIC_IPS": "203.0.113.10, 2001:db8::1"})); err != nil {
		t.Error(err)
	}
}

func TestSecretsOnlyFromFiles(t *testing.T) {
	prod, _ := LoadConfig(envMap(nil))
	dev, _ := LoadConfig(envMap(map[string]string{"SHIELD_ENV": "dev"}))
	withKey := envMap(map[string]string{"SHIELD_MASTER_KEY": "abc"})
	if err := CheckSecretEnv(prod, withKey, nil); err == nil || !strings.Contains(err.Error(), "SHIELD_MASTER_KEY") ||
		!strings.Contains(err.Error(), "SHIELD_MASTER_KEY_FILE") {
		t.Fatalf("producción con SHIELD_MASTER_KEY en el entorno: %v", err)
	}
	if err := CheckSecretEnv(prod, envMap(map[string]string{"POSTGRES_PASSWORD": "x"}), nil); err == nil || !strings.Contains(err.Error(), "POSTGRES_PASSWORD") {
		t.Fatalf("producción con POSTGRES_PASSWORD: %v", err)
	}
	if err := CheckSecretEnv(dev, withKey, nil); err != nil {
		t.Fatalf("dev solo advierte: %v", err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "secret")
	if err := os.WriteFile(p, []byte("valor\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := ReadSecret(prod, "SHIELD_MASTER_KEY_FILE", p, nil)
	if err != nil || string(b) != "valor" {
		t.Fatalf("ReadSecret: %q %v", b, err)
	}
	if _, err := ReadSecret(prod, "SHIELD_MASTER_KEY_FILE", "", nil); err == nil || !strings.Contains(err.Error(), "SHIELD_MASTER_KEY_FILE") {
		t.Fatalf("falta de archivo no nombrada: %v", err)
	}
	if _, err := ReadSecret(prod, "SHIELD_MASTER_KEY_FILE", filepath.Join(dir, "no"), nil); err == nil {
		t.Fatal("archivo inexistente aceptado")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadSecret(prod, "SHIELD_MASTER_KEY_FILE", p, nil); err == nil || !strings.Contains(err.Error(), p) {
			t.Fatalf("archivo legible por otros aceptado en producción: %v", err)
		}
		if _, err := ReadSecret(dev, "SHIELD_MASTER_KEY_FILE", p, nil); err != nil {
			t.Fatalf("dev advierte y sigue: %v", err)
		}
	}
}

func TestEnvFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "shield.env")
	content := "\uFEFF# comentario\n\nSHIELD_ENV=dev\nexport SHIELD_DB_HOST = db.local \nSHIELD_APP_DOMAIN=\"app.example.com\"\nX='a=b'\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := ParseEnvFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if m["SHIELD_ENV"] != "dev" || m["SHIELD_DB_HOST"] != "db.local" || m["SHIELD_APP_DOMAIN"] != "app.example.com" || m["X"] != "a=b" {
		t.Fatalf("parse inesperado: %v", m)
	}
	if err := os.WriteFile(p, []byte("SIN_IGUAL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnvFile(p); err == nil || !strings.Contains(err.Error(), ":1") {
		t.Fatalf("línea inválida: %v", err)
	}
}

type fixedClock struct{ t time.Time }

func (c *fixedClock) Now() time.Time { return c.t }

func TestRateLimiter(t *testing.T) {
	c := &fixedClock{t: time.Unix(1000, 0)}
	rl := NewRateLimiter(LoginAttemptsPerMinute, time.Minute, c)
	for i := 0; i < LoginAttemptsPerMinute; i++ {
		if !rl.Allow("1.2.3.4") {
			t.Fatalf("intento %d rechazado", i+1)
		}
	}
	if rl.Allow("1.2.3.4") {
		t.Fatal("el intento 11 debería rechazarse")
	}
	if !rl.Allow("5.6.7.8") {
		t.Fatal("otra IP tiene su propio contador")
	}
	c.t = c.t.Add(time.Minute)
	if !rl.Allow("1.2.3.4") {
		t.Fatal("la ventana se reinicia al minuto")
	}
}

func TestCSRF(t *testing.T) {
	tok := CSRFToken("sesion-1")
	if !CheckCSRF("sesion-1", tok) || CheckCSRF("sesion-2", tok) || CheckCSRF("sesion-1", "") || CheckCSRF("", tok) {
		t.Fatal("CSRF")
	}
}

func TestPreparePolicyGuardrailsAndE1(t *testing.T) {
	d := domain.PolicyDerived{ServerIPs: []string{"203.0.113.10"}, HeartbeatSeconds: 15}
	base := shieldv1.DefaultPolicy()
	p, reds, err := PreparePolicy(base, nil, d, 1, nil)
	if err != nil || p.Version != 1 || len(reds) != 0 {
		t.Fatalf("v1: %v", err)
	}
	enforce := base
	enforce.Mode = shieldv1.ModeEnforce
	if _, _, err := PreparePolicy(enforce, &p, d, 2, nil); !isCode(err, domain.CodeE1NotAllowed) {
		t.Fatalf("enforce: %v", err)
	}
	auto := base
	auto.Response.AutoEnabled = true
	if _, _, err := PreparePolicy(auto, &p, d, 2, nil); !isCode(err, domain.CodeE1NotAllowed) {
		t.Fatalf("auto_enabled: %v", err)
	}
	bad := base
	bad.Thresholds.Critical = bad.Thresholds.High
	_, _, err = PreparePolicy(bad, &p, d, 2, nil)
	if !isCode(err, domain.CodeGuardrail) {
		t.Fatalf("umbrales inválidos: %v", err)
	}
	if e, _ := domain.AsError(err); len(e.Details.([]policyguard.Violation)) == 0 {
		t.Fatal("details debería ser la lista de Violation")
	}
	d2 := d
	d2.Allowlist = []shieldv1.AllowlistEntry{{ID: "a", Kind: shieldv1.AllowSHA256, SHA256: strings.Repeat("ab", 32), Reason: "x"}}
	_, reds, err = PreparePolicy(base, &p, d2, 2, nil)
	if err != nil || len(reds) == 0 {
		t.Fatalf("un alta de allowlist es una reducción: %v %v", reds, err)
	}
}

func isCode(err error, c domain.ErrorCode) bool {
	e, ok := domain.AsError(err)
	return ok && e.Code == c
}

func TestNormalizeAllowlist(t *testing.T) {
	ok := shieldv1.AllowlistEntry{Kind: shieldv1.AllowSigner, Signer: "Contoso Ltd", PathPrefix: `C:\Program Files\Contoso\`, Reason: "ERP", ID: "lo-ignora"}
	if _, err := normalizeAllowlist(ok); err != nil {
		t.Fatal(err)
	}
	risky := ok
	risky.PathPrefix = `C:\Users\juan\AppData\Local\Temp\`
	if _, err := normalizeAllowlist(risky); !isCode(err, domain.CodeGuardrail) {
		t.Fatalf("ruta escribible por usuarios: %v", err)
	}
	pathOnly := shieldv1.AllowlistEntry{Kind: "path", PathPrefix: `C:\x\`, Reason: "x"}
	if _, err := normalizeAllowlist(pathOnly); !isCode(err, domain.CodeValidation) {
		t.Fatalf("ruta sola: %v", err)
	}
	noReason := shieldv1.AllowlistEntry{Kind: shieldv1.AllowSHA256, SHA256: strings.Repeat("AB", 32)}
	if _, err := normalizeAllowlist(noReason); !isCode(err, domain.CodeValidation) {
		t.Fatalf("sin motivo: %v", err)
	}
	noReason.Reason = "ok"
	r, err := normalizeAllowlist(noReason)
	if err != nil || r.SHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("sha256 en minúsculas: %v", err)
	}
}

func TestValidateEvent(t *testing.T) {
	now := time.Now().UTC()
	sig := func() shieldv1.AgentEvent {
		return shieldv1.AgentEvent{ID: domain.NewID(), Kind: shieldv1.EventSignal, TS: now,
			Signal: &shieldv1.Signal{ID: "s1", TS: now, Type: shieldv1.SigCanaryModified, Severity: 1, Confidence: 1, P: 1}}
	}
	ev := sig()
	if err := validateEvent(&ev, now); err != nil {
		t.Fatal(err)
	}
	future := sig()
	future.TS = now.Add(time.Hour)
	future.Signal.TS = now.Add(time.Hour)
	if err := validateEvent(&future, now); err != nil || !future.TS.Equal(now) || !future.Signal.TS.Equal(now) {
		t.Fatalf("ts futuro se lleva a ahora: %v %s", err, future.TS)
	}
	bad := []func(e *shieldv1.AgentEvent){
		func(e *shieldv1.AgentEvent) { e.ID = "no-uuid" },
		func(e *shieldv1.AgentEvent) { e.Signal = nil },
		func(e *shieldv1.AgentEvent) { e.Signal.Type = "inventado" },
		func(e *shieldv1.AgentEvent) { e.Signal.P = 2 },
		func(e *shieldv1.AgentEvent) { e.TS = now.Add(-100 * 24 * time.Hour) },
		func(e *shieldv1.AgentEvent) { e.Kind = shieldv1.EventResponse },
		func(e *shieldv1.AgentEvent) { e.Kind = "otro" },
	}
	for i, mut := range bad {
		e := sig()
		mut(&e)
		if err := validateEvent(&e, now); err == nil {
			t.Errorf("caso %d aceptado", i)
		}
	}
	dec := shieldv1.AgentEvent{ID: domain.NewID(), Kind: shieldv1.EventDecision, TS: now, Decision: &shieldv1.Decision{ID: "d", TS: now,
		Level: shieldv1.LevelHigh, Score: 70, Actions: []shieldv1.Action{{Kind: "formatear_disco"}}}}
	if err := validateEvent(&dec, now); err == nil {
		t.Error("acción desconocida aceptada")
	}
}

func TestSuggestAllowlist(t *testing.T) {
	inc := domain.Incident{ID: "i1", HostID: "h1"}
	signed := []domain.SignalRecord{{Signal: shieldv1.Signal{Image: `C:\Program Files\Contoso\erp.exe`, Signer: "Contoso", ImageSHA256: "aa"}}}
	s := suggestAllowlist(inc, signed, nil)
	if s == nil || s.Kind != shieldv1.AllowSigner || s.PathPrefix != `C:\Program Files\Contoso\` || s.HostID != "h1" {
		t.Fatalf("sugerencia con firmante: %+v", s)
	}
	unsigned := []domain.SignalRecord{{Signal: shieldv1.Signal{Image: `C:\tools\x.exe`, ImageSHA256: "BB"}}}
	if s := suggestAllowlist(inc, unsigned, nil); s == nil || s.Kind != shieldv1.AllowSHA256 || s.SHA256 != "bb" {
		t.Fatalf("sugerencia por hash: %+v", s)
	}
	if s := suggestAllowlist(inc, nil, nil); s != nil {
		t.Fatal("sin evidencia no hay sugerencia")
	}
}
