package domain

import (
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func sig(t shieldv1.SignalType, pid uint32, at time.Time) shieldv1.Signal {
	return shieldv1.Signal{ID: string(t), TS: at, Type: t, PID: pid, Image: `C:\Users\u\AppData\Local\Temp\x.exe`}
}

// Ejemplos del design §4.3, tal cual.
func TestScoreDesignExamples(t *testing.T) {
	const hashOK = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	allowCanary := shieldv1.DefaultPolicy()
	allowCanary.Allowlist = []shieldv1.AllowlistEntry{{ID: "a1", Kind: shieldv1.AllowSHA256, SHA256: hashOK}}
	permitted := sig(shieldv1.SigCanaryModified, 10, t0)
	permitted.ImageSHA256 = hashOK

	cases := []struct {
		name    string
		policy  shieldv1.Policy
		signals []shieldv1.Signal
		score   int
		level   shieldv1.Level
	}{
		{"vssadmin delete + escritura masiva = 85 High", shieldv1.DefaultPolicy(),
			[]shieldv1.Signal{sig(shieldv1.SigShadowCopyDeleteCmd, 10, t0), sig(shieldv1.SigMassFileModification, 10, t0)},
			85, shieldv1.LevelHigh},
		{"+ ráfaga de extensión = 95 Critical", shieldv1.DefaultPolicy(),
			[]shieldv1.Signal{sig(shieldv1.SigShadowCopyDeleteCmd, 10, t0), sig(shieldv1.SigMassFileModification, 10, t0),
				sig(shieldv1.SigExtensionChangeBurst, 10, t0)},
			95, shieldv1.LevelCritical},
		{"hash del feed solo = 77 High", shieldv1.DefaultPolicy(),
			[]shieldv1.Signal{sig(shieldv1.SigIntelHashMatch, 10, t0)}, 77, shieldv1.LevelHigh},
		// El design dice "con cualquier comportamiento, Critical", pero con
		// UNA sola escritura masiva (p 0.48) da 88: hace falta que la masiva
		// sature (dos o más ventanas) o un comportamiento con p ≥ 0.58.
		{"hash del feed + una sola escritura masiva = 88 High", shieldv1.DefaultPolicy(),
			[]shieldv1.Signal{sig(shieldv1.SigIntelHashMatch, 10, t0), sig(shieldv1.SigMassFileModification, 10, t0)},
			88, shieldv1.LevelHigh},
		{"canario no permitido = 100", shieldv1.DefaultPolicy(),
			[]shieldv1.Signal{sig(shieldv1.SigCanaryModified, 10, t0)}, 100, shieldv1.LevelCritical},
		{"canario permitido = 0", allowCanary, []shieldv1.Signal{permitted}, 0, shieldv1.LevelNone},
		{"defender other usa la variante (0.35)", shieldv1.DefaultPolicy(),
			[]shieldv1.Signal{{TS: t0, Type: shieldv1.SigDefenderDetection, Detail: map[string]string{"variant": "other"}}},
			35, shieldv1.LevelNone},
		{"tipo desconocido no suma", shieldv1.DefaultPolicy(),
			[]shieldv1.Signal{{TS: t0, Type: "update_now"}}, 0, shieldv1.LevelNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := NewEngine(c.policy, "agent-1")
			var a Assessment
			for _, s := range c.signals {
				a = e.Observe(s, t0)
			}
			if a.Score != c.score || a.Level != c.level {
				t.Fatalf("score %d (%s), esperaba %d (%s); contribuyentes %+v", a.Score, a.Level, c.score, c.level, a.Contributors)
			}
		})
	}
}

// "Hash del feed con cualquier comportamiento, Critical": con
// ransom_note (0.56) o ráfaga, intel + comportamiento pasa 90.
func TestIntelPlusBehaviourIsCritical(t *testing.T) {
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	e.Observe(sig(shieldv1.SigIntelHashMatch, 10, t0), t0)
	a := e.Observe(sig(shieldv1.SigExtensionChangeBurst, 10, t0), t0)
	if a.Level != shieldv1.LevelCritical {
		t.Fatalf("intel + ráfaga debía ser Critical, fue %d (%s)", a.Score, a.Level)
	}
}

func TestSignalFieldsCompletedByEngine(t *testing.T) {
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	s := sig(shieldv1.SigShadowCopyDeleteCmd, 10, t0)
	s.Allowed = true // lo que diga el sensor se ignora
	a := e.Observe(s, t0)
	got := a.Signal
	if got.Allowed || got.Severity != 0.9 || got.Confidence != 0.8 || got.P != 0.72 {
		t.Fatalf("señal mal completada: %+v", got)
	}
}

func TestSingleNoisyTypeNeverCritical(t *testing.T) {
	for _, typ := range shieldv1.AllSignalTypes {
		if typ == shieldv1.SigCanaryModified {
			continue
		}
		e := NewEngine(shieldv1.DefaultPolicy(), "a")
		var a Assessment
		for i := 0; i < 500; i++ {
			a = e.Observe(sig(typ, 10, t0), t0)
		}
		if a.Level == shieldv1.LevelCritical {
			t.Errorf("%s sola llegó a Critical (%d): el tope por tipo debe impedirlo", typ, a.Score)
		}
	}
}

func TestIndependentSignalsCombine(t *testing.T) {
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	a1 := e.Observe(sig(shieldv1.SigBackupServiceStopped, 0, t0), t0)
	e2 := NewEngine(shieldv1.DefaultPolicy(), "a")
	b1 := e2.Observe(sig(shieldv1.SigDefenderCFABlock, 0, t0), t0)
	a2 := e.Observe(sig(shieldv1.SigDefenderCFABlock, 0, t0), t0)
	if a2.Score <= a1.Score || a2.Score <= b1.Score || a2.Score > 100 {
		t.Fatalf("combinado %d debe superar a %d y %d sin pasar 100", a2.Score, a1.Score, b1.Score)
	}
}

func TestDecayAndWindow(t *testing.T) {
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	a := e.Observe(sig(shieldv1.SigIntelHashMatch, 10, t0), t0)
	if a.Score != 77 {
		t.Fatalf("inicial %d", a.Score)
	}
	// Una vida media (60 s): 0.765 / 2 = 0.3825.
	if a := e.Tick(t0.Add(60 * time.Second)); a.Score != 38 {
		t.Fatalf("a los 60 s esperaba 38, obtuve %d", a.Score)
	}
	prev := 100
	for s := 0; s <= 300; s += 30 {
		a := e.Tick(t0.Add(time.Duration(s) * time.Second))
		if a.Score > prev {
			t.Fatalf("el score subió sin señales: %d > %d", a.Score, prev)
		}
		prev = a.Score
	}
	// Pasada la ventana W=300 s la señal se descarta.
	if a := e.Tick(t0.Add(301 * time.Second)); a.Score != 0 || len(a.Contributors) != 0 {
		t.Fatalf("pasada W debía ser 0, fue %d %+v", a.Score, a.Contributors)
	}
}

func TestCanaryTriggerNotConfigurable(t *testing.T) {
	p := shieldv1.DefaultPolicy()
	p.Weights[string(shieldv1.SigCanaryModified)] = shieldv1.Weight{Severity: 0.1, Confidence: 0.1, Cap: 0.1}
	e := NewEngine(p, "a")
	// Aunque llegue con 2 s de latencia, el disparo directo es 100.
	a := e.Observe(sig(shieldv1.SigCanaryModified, 4321, t0), t0.Add(2*time.Second))
	if a.Score != 100 || a.Level != shieldv1.LevelCritical || !a.CanaryTrigger {
		t.Fatalf("canario debía dar 100 Critical, dio %d %s", a.Score, a.Level)
	}
	if a.AttributedPID != 4321 {
		t.Fatalf("atribución %d", a.AttributedPID)
	}
}

func TestThresholdCrossing(t *testing.T) {
	// risk-scoring "Cruce de umbral": de 85 (High) a ≥ 90 (Critical), con
	// cambio registrado.
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	e.Observe(sig(shieldv1.SigShadowCopyDeleteCmd, 10, t0), t0)
	a := e.Observe(sig(shieldv1.SigMassFileModification, 10, t0), t0)
	if a.Score != 85 || a.Level != shieldv1.LevelHigh {
		t.Fatalf("esperaba 85 High, %d %s", a.Score, a.Level)
	}
	a = e.Observe(sig(shieldv1.SigRansomNoteCreated, 10, t0), t0)
	if a.Level != shieldv1.LevelCritical || !a.Changed || a.PrevLevel != shieldv1.LevelHigh {
		t.Fatalf("esperaba cambio High->Critical, %+v", a)
	}
}

func TestHysteresis(t *testing.T) {
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	a := e.Observe(sig(shieldv1.SigCanaryModified, 10, t0), t0)
	if !a.Changed || a.Level != shieldv1.LevelCritical {
		t.Fatal("debía subir a Critical")
	}
	// El canario decae: 0.5^(t/60) < 0.80 desde ~19.3 s. Desde ahí hacen
	// falta 120 s seguidos para bajar.
	changes := 0
	var firstDrop time.Duration
	var dropTo shieldv1.Level
	for s := 1; s <= 200; s++ {
		a := e.Tick(t0.Add(time.Duration(s) * time.Second))
		if a.Changed {
			changes++
			if changes == 1 {
				firstDrop, dropTo = time.Duration(s)*time.Second, a.Level
			}
		}
	}
	if firstDrop < 139*time.Second || firstDrop > 141*time.Second {
		t.Fatalf("la bajada debía ocurrir a ~140 s, ocurrió a %s", firstDrop)
	}
	if dropTo == shieldv1.LevelCritical {
		t.Fatal("debía bajar de nivel")
	}
}

func TestHysteresisTimerResetsWhenScoreRises(t *testing.T) {
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	e.Observe(sig(shieldv1.SigCanaryModified, 10, t0), t0)
	// A los 100 s ya lleva ~80 s por debajo de 80; una señal nueva lo
	// vuelve a subir y reinicia la cuenta.
	for s := 1; s <= 100; s++ {
		e.Tick(t0.Add(time.Duration(s) * time.Second))
	}
	e.Observe(sig(shieldv1.SigCanaryModified, 10, t0.Add(100*time.Second)), t0.Add(100*time.Second))
	for s := 101; s <= 230; s++ {
		if a := e.Tick(t0.Add(time.Duration(s) * time.Second)); a.Changed {
			t.Fatalf("no debía bajar a los %d s: el temporizador se reinició a los 100 s", s)
		}
	}
}

func TestHysteresisBandKeepsLevel(t *testing.T) {
	// High con score 65 (dentro de la banda 60..69) no baja nunca.
	p := shieldv1.DefaultPolicy()
	p.Decay.HalfLifeSeconds = 300
	p.Decay.WindowSeconds = 900
	e := NewEngine(p, "a")
	e.Observe(sig(shieldv1.SigShadowCopyDeleteCmd, 10, t0), t0) // 72 High
	for s := 1; s <= 600; s++ {
		a := e.Tick(t0.Add(time.Duration(s) * time.Second))
		if a.Score >= 60 && a.Level != shieldv1.LevelHigh {
			t.Fatalf("a los %d s con score %d bajó de High", s, a.Score)
		}
	}
}

func TestDecisionsOnlyOnLevelChange(t *testing.T) {
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	changes := 0
	for i := 0; i < 50; i++ {
		if a := e.Observe(sig(shieldv1.SigMassFileModification, 10, t0), t0); a.Changed {
			changes++
		}
	}
	// none -> medium (0.48) y medium -> high (saturado en 0.75): 2 cambios.
	if changes != 2 {
		t.Fatalf("esperaba 2 cambios de nivel, hubo %d", changes)
	}
}

func TestMedium(t *testing.T) {
	// Score de 45: Medium, sin acción, y el máximo queda registrado.
	e := NewEngine(shieldv1.DefaultPolicy(), "a")
	p := shieldv1.DefaultPolicy()
	p.Weights[string(shieldv1.SigBackupServiceStopped)] = shieldv1.Weight{Severity: 0.9, Confidence: 0.5, Cap: 0.6}
	e.SetPolicy(p)
	a := e.Observe(sig(shieldv1.SigBackupServiceStopped, 10, t0), t0)
	if a.Score != 45 || a.Level != shieldv1.LevelMedium {
		t.Fatalf("esperaba 45 Medium, %d %s", a.Score, a.Level)
	}
	if acts := Decide(a, p, HostProfile{}, KillSwitch{}); len(acts) != 0 {
		t.Fatalf("Medium no debe accionar: %+v", acts)
	}
	if m, at := e.Max24h(t0.Add(time.Hour)); m != 45 || !at.Equal(t0) {
		t.Fatalf("máximo 24 h %d %s", m, at)
	}
	// Una política con High 80 no mueve Medium (constante embebida).
	p.Thresholds.High = 80
	if LevelFor(p, 45) != shieldv1.LevelMedium || LevelFor(p, 39) != shieldv1.LevelNone {
		t.Fatal("Medium debe seguir en 40")
	}
}

func TestMaxTracker(t *testing.T) {
	var m MaxTracker
	m.Record(t0, 30)
	m.Record(t0.Add(time.Hour), 90)
	m.Record(t0.Add(2*time.Hour), 50)
	for i := 0; i < 1000; i++ {
		m.Record(t0.Add(3*time.Hour+time.Duration(i)*time.Second), 100-i%101)
	}
	if len(m.Points()) > 101 {
		t.Fatalf("la cola debe quedar acotada, tiene %d", len(m.Points()))
	}
	if s, _ := m.Max(t0.Add(4 * time.Hour)); s != 100 {
		t.Fatalf("max %d", s)
	}
	var m2 MaxTracker
	m2.Record(t0, 90)
	m2.Record(t0.Add(time.Hour), 50)
	if s, at := m2.Max(t0.Add(24*time.Hour + time.Minute)); s != 50 || !at.Equal(t0.Add(time.Hour)) {
		t.Fatalf("pasadas 24 h el 90 debía vencer: %d %s", s, at)
	}
	if !m2.ReachedSince(t0.Add(2*time.Hour), MediumThreshold) {
		t.Fatal("llegó a Medium")
	}
	var m4 MaxTracker
	m4.Record(t0, 90)
	m4.Record(t0.Add(time.Hour), 50)
	var m3 MaxTracker
	m3.Restore(m4.Points())
	if s, _ := m3.Max(t0.Add(2 * time.Hour)); s != 90 {
		t.Fatalf("restore: %d", s)
	}
}
