package domain_test

import (
	"testing"
	"time"

	"ransomware-shield/agent/internal/domain"
)

var t0 = time.Unix(1_700_000_000, 0).UTC()

func sig(typ domain.SignalType, at time.Time) domain.Signal {
	return domain.Signal{Type: typ, At: at, PID: 4242}
}

func observeAll(e *domain.Engine, at time.Time, types ...domain.SignalType) domain.Assessment {
	var a domain.Assessment
	for _, typ := range types {
		a = e.Observe(sig(typ, at), at)
	}
	return a
}

// Design 4.3 worked examples.
func TestScoreDesignExamples(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		types []domain.SignalType
		score int
		level domain.Level
	}{
		{"shadow delete plus mass modification", []domain.SignalType{domain.ShadowCopyDeleteCmd, domain.MassFileModification}, 85, domain.LevelHigh},
		{"plus extension burst", []domain.SignalType{domain.ShadowCopyDeleteCmd, domain.MassFileModification, domain.ExtensionChangeBurst}, 94, domain.LevelCritical},
		{"intel hash alone", []domain.SignalType{domain.IntelHashMatch}, 77, domain.LevelHigh},
		{"two medium signals", []domain.SignalType{domain.BackupServiceStopped, domain.AgentTamper}, 67, domain.LevelMedium},
		{"single weak signal", []domain.SignalType{domain.BackupServiceStopped}, 36, domain.LevelLow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := domain.NewEngine(domain.DefaultConfig())
			a := observeAll(e, t0, tc.types...)
			if a.Score != tc.score || a.Level != tc.level {
				t.Fatalf("got score=%d level=%v, want %d %v", a.Score, a.Level, tc.score, tc.level)
			}
		})
	}
}

func TestReconfigureKeepsAccumulatedState(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := observeAll(e, t0, domain.ShadowCopyDeleteCmd, domain.MassFileModification)
	if a.Score != 85 || a.Level != domain.LevelHigh {
		t.Fatalf("setup: %+v", a)
	}

	cfg := domain.DefaultConfig()
	w := cfg.Weights[domain.MassFileModification]
	w.Cap = 0.30
	cfg.Weights[domain.MassFileModification] = w
	e.Reconfigure(cfg)

	// Same signals, new cap: 1-(1-0.72)*(1-0.30) = 80.4.
	a = e.Evaluate(t0)
	if a.Score != 80 {
		t.Fatalf("score after cap change = %d, want 80", a.Score)
	}
	if a.Level != domain.LevelHigh {
		t.Fatalf("level = %v, want High kept", a.Level)
	}
}

func TestReconfigureAppliesThresholdsAndDecay(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	observeAll(e, t0, domain.ShadowCopyDeleteCmd, domain.MassFileModification) // 85

	cfg := domain.DefaultConfig()
	cfg.Critical = 85
	cfg.High = 60
	e.Reconfigure(cfg)
	a := e.Evaluate(t0)
	if a.Level != domain.LevelCritical {
		t.Fatalf("85 with Critical=85 must be Critical, got %v", a.Level)
	}

	// A shorter half-life makes the same evidence fade faster.
	slow := domain.NewEngine(domain.DefaultConfig())
	fast := domain.NewEngine(domain.DefaultConfig())
	for _, e := range []*domain.Engine{slow, fast} {
		observeAll(e, t0, domain.ShadowCopyDeleteCmd)
	}
	quick := domain.DefaultConfig()
	quick.HalfLife = 15 * time.Second
	fast.Reconfigure(quick)
	at := t0.Add(60 * time.Second)
	if s, f := slow.Evaluate(at).Score, fast.Evaluate(at).Score; f >= s {
		t.Fatalf("fast decay score %d must be below slow %d", f, s)
	}
}

func TestReconfigureDropsSignalTypesThatNoLongerExist(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	observeAll(e, t0, domain.ShadowCopyDeleteCmd, domain.MassFileModification)

	cfg := domain.DefaultConfig()
	delete(cfg.Weights, domain.MassFileModification)
	e.Reconfigure(cfg)

	a := e.Evaluate(t0)
	if a.Score != 72 { // only shadow delete is left: 0.9 x 0.8
		t.Fatalf("score = %d, want 72", a.Score)
	}
	for _, c := range a.Contributions {
		if c.Type == domain.MassFileModification {
			t.Fatalf("dropped type still contributes: %+v", c)
		}
	}
}

func TestReconfigureShorterWindowPrunes(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	observeAll(e, t0, domain.ShadowCopyDeleteCmd)
	cfg := domain.DefaultConfig()
	cfg.Window = 60 * time.Second
	e.Reconfigure(cfg)
	if a := e.Evaluate(t0.Add(100 * time.Second)); a.Score != 0 {
		t.Fatalf("signal outside the new window still scores %d", a.Score)
	}
}

func TestIndependentSignalsExceedEachAlone(t *testing.T) {
	t.Parallel()
	one := observeAll(domain.NewEngine(domain.DefaultConfig()), t0, domain.BackupServiceStopped)
	both := observeAll(domain.NewEngine(domain.DefaultConfig()), t0, domain.BackupServiceStopped, domain.AgentTamper)
	if both.Score <= one.Score || both.Score > 100 {
		t.Fatalf("combined %d must exceed single %d and stay <= 100", both.Score, one.Score)
	}
}

func TestSignalFamilies(t *testing.T) {
	t.Parallel()
	want := map[domain.SignalType]domain.Family{
		domain.MassFileModification:   domain.FamilyFileActivity,
		domain.ExtensionChangeBurst:   domain.FamilyFileActivity,
		domain.RansomNoteCreated:      domain.FamilyRansomNote,
		domain.ShadowCopyDeleteCmd:    domain.FamilySabotage,
		domain.BackupCatalogDeleteCmd: domain.FamilySabotage,
		domain.BcdeditRecoveryOff:     domain.FamilySabotage,
		domain.ShadowCopyCountDrop:    domain.FamilySabotage,
		domain.BackupServiceStopped:   domain.FamilySabotage,
		domain.DefenderTamper:         domain.FamilySabotage,
		domain.DefenderDetection:      domain.FamilyDefender,
		domain.DefenderCFABlock:       domain.FamilyDefender,
		domain.IntelHashMatch:         domain.FamilyIntel,
		domain.AgentTamper:            domain.FamilyTamper,
		domain.SensorDegraded:         domain.FamilyTamper,
		domain.DefenseEvasion:         domain.FamilySabotage,
		domain.CanaryModified:         domain.FamilyCanary,
	}
	for typ := range domain.DefaultWeights() {
		got, ok := want[typ]
		if !ok {
			t.Errorf("signal type %s has no expected family in this test", typ)
			continue
		}
		if f := typ.Family(); f != got {
			t.Errorf("%s family = %q, want %q", typ, f, got)
		}
	}
}

// Corroboration counts families, not types: two types of one family are one
// witness, so a single family caps at High however loud it is.
func TestSingleFamilyCapsAtHigh(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	var a domain.Assessment
	for range 100 {
		e.Observe(sig(domain.MassFileModification, t0), t0)
		a = e.Observe(sig(domain.ExtensionChangeBurst, t0), t0)
	}
	if a.Level != domain.LevelHigh || a.Score >= 90 {
		t.Fatalf("file activity alone must stay High, got score=%d level=%v", a.Score, a.Level)
	}
}

func TestTwoFamiliesCanReachCritical(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	var a domain.Assessment
	for range 10 {
		e.Observe(sig(domain.MassFileModification, t0), t0)
		e.Observe(sig(domain.ExtensionChangeBurst, t0), t0)
	}
	a = e.Observe(sig(domain.RansomNoteCreated, t0), t0)
	if a.Level != domain.LevelCritical {
		t.Fatalf("file activity plus a ransom note must reach Critical: %+v", a)
	}
}

// A single family never forces Critical by stacking several of its types,
// even when the raw noisy-OR passes the Critical threshold.
func TestSabotageTypesAloneStayBelowCritical(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := observeAll(e, t0, domain.ShadowCopyDeleteCmd, domain.BackupCatalogDeleteCmd,
		domain.BcdeditRecoveryOff, domain.ShadowCopyCountDrop, domain.BackupServiceStopped)
	if a.Level >= domain.LevelCritical {
		t.Fatalf("sabotage family alone reached %v (score %d)", a.Level, a.Score)
	}
}

// A noisy sensor alone must never reach Critical, however loud it is.
func TestSingleSensorNeverCritical(t *testing.T) {
	t.Parallel()
	for typ := range domain.DefaultWeights() {
		if typ == domain.CanaryModified {
			continue
		}
		e := domain.NewEngine(domain.DefaultConfig())
		var a domain.Assessment
		for range 200 {
			a = e.Observe(sig(typ, t0), t0)
		}
		if a.Level >= domain.LevelCritical {
			t.Errorf("%s alone reached %v (score %d)", typ, a.Level, a.Score)
		}
	}
}

func TestTypeCapApplies(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	var a domain.Assessment
	for range 50 {
		a = e.Observe(sig(domain.MassFileModification, t0), t0)
	}
	if a.Score != 75 {
		t.Fatalf("mass_file_modification cap is 0.75, got score %d", a.Score)
	}
}

func TestDecayOverInjectedTime(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	e.Observe(sig(domain.ShadowCopyDeleteCmd, t0), t0)
	tests := []struct {
		after time.Duration
		score int
	}{
		{0, 72},
		{60 * time.Second, 36},
		{120 * time.Second, 18},
		{299 * time.Second, 2},
		{301 * time.Second, 0},
	}
	prev := 101
	for _, tc := range tests {
		a := e.Evaluate(t0.Add(tc.after))
		if a.Score != tc.score {
			t.Errorf("after %v: score %d, want %d", tc.after, a.Score, tc.score)
		}
		if a.Score >= prev {
			t.Errorf("after %v: score must keep falling, %d >= %d", tc.after, a.Score, prev)
		}
		prev = a.Score
	}
}

func TestCanaryIsDirectCritical(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := e.Observe(domain.Signal{Type: domain.CanaryModified, At: t0, PID: 777}, t0)
	if a.Score != 100 || a.Level != domain.LevelCritical || !a.Direct || a.PID != 777 {
		t.Fatalf("canary: %+v", a)
	}
}

func TestAllowedProcessContributesNothing(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := e.Observe(domain.Signal{Type: domain.CanaryModified, At: t0, PID: 9, Allowed: true}, t0)
	if a.Score != 0 || a.Level != domain.LevelLow || a.Direct {
		t.Fatalf("allowed canary touch must not score: %+v", a)
	}
	a = e.Observe(domain.Signal{Type: domain.MassFileModification, At: t0, PID: 9, Allowed: true}, t0)
	if a.Score != 0 {
		t.Fatalf("allowed mass modification must not score: %+v", a)
	}
}

func TestUnknownSignalIgnored(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	if a := e.Observe(domain.Signal{Type: "nope", At: t0}, t0); a.Score != 0 {
		t.Fatalf("unknown type scored %d", a.Score)
	}
}

func TestSeverityConfidenceOverride(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	// Defender non-ransomware family: 0.5 x 0.7 = 0.35.
	a := e.Observe(domain.Signal{Type: domain.DefenderDetection, At: t0, Severity: 0.5, Confidence: 0.7}, t0)
	if a.Score != 35 {
		t.Fatalf("got %d, want 35", a.Score)
	}
}

func TestLevelBoundaries(t *testing.T) {
	t.Parallel()
	cfg := domain.DefaultConfig()
	tests := []struct {
		score int
		want  domain.Level
	}{
		{0, domain.LevelLow}, {39, domain.LevelLow},
		{40, domain.LevelMedium}, {69, domain.LevelMedium},
		{70, domain.LevelHigh}, {89, domain.LevelHigh},
		{90, domain.LevelCritical}, {100, domain.LevelCritical},
	}
	for _, tc := range tests {
		if got := cfg.LevelFor(tc.score); got != tc.want {
			t.Errorf("score %d: got %v want %v", tc.score, got, tc.want)
		}
	}
	cfg.High = 80
	if cfg.LevelFor(75) != domain.LevelMedium || cfg.LevelFor(45) != domain.LevelMedium {
		t.Error("with High=80, 75 and 45 are Medium (Medium floor stays 40)")
	}
	if domain.MediumThreshold != 40 {
		t.Error("Medium threshold is an embedded constant of 40")
	}
}

func TestThresholdCrossingReportsChange(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := observeAll(e, t0, domain.ShadowCopyDeleteCmd, domain.MassFileModification)
	if a.Level != domain.LevelHigh {
		t.Fatalf("setup: %+v", a)
	}
	a = e.Observe(sig(domain.ExtensionChangeBurst, t0), t0)
	if a.Level != domain.LevelCritical || a.Previous != domain.LevelHigh || !a.Changed {
		t.Fatalf("expected High to Critical change, got %+v", a)
	}
	a = e.Observe(sig(domain.ExtensionChangeBurst, t0), t0)
	if a.Changed {
		t.Fatalf("no level change expected: %+v", a)
	}
}

func TestHysteresisHoldsLevelThenDrops(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	e.Observe(domain.Signal{Type: domain.CanaryModified, At: t0, PID: 1}, t0)

	// 100 * 0.5^(20/60) = 79.4 < 80: below Critical-10, hold starts here.
	if a := e.Evaluate(t0.Add(20 * time.Second)); a.Level != domain.LevelCritical {
		t.Fatalf("t+20s should still be Critical: %+v", a)
	}
	// 100s later (< 120s hold): still Critical.
	if a := e.Evaluate(t0.Add(119 * time.Second)); a.Level != domain.LevelCritical || a.Changed {
		t.Fatalf("t+119s should hold Critical: %+v", a)
	}
	// Hold elapsed (>= 120s below 80): drops, reported once.
	a := e.Evaluate(t0.Add(141 * time.Second))
	if a.Level == domain.LevelCritical || !a.Changed || a.Previous != domain.LevelCritical {
		t.Fatalf("t+141s should have dropped: %+v", a)
	}
	if a2 := e.Evaluate(t0.Add(142 * time.Second)); a2.Changed {
		t.Fatalf("drop must be reported once: %+v", a2)
	}
}

func TestHysteresisHoldResetsWhenScoreRecovers(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	e.Observe(domain.Signal{Type: domain.CanaryModified, At: t0, PID: 1}, t0)
	e.Evaluate(t0.Add(20 * time.Second)) // below 80, hold starts
	// A fresh canary touch lifts the score back to 100 and cancels the hold.
	at := t0.Add(60 * time.Second)
	e.Observe(domain.Signal{Type: domain.CanaryModified, At: at, PID: 1}, at)
	// 150s after the first touch but only 90s after the second: still Critical.
	if a := e.Evaluate(t0.Add(150 * time.Second)); a.Level != domain.LevelCritical {
		t.Fatalf("hold must restart after recovery: %+v", a)
	}
}

func TestHysteresisStaysWhileScoreAboveLowerBand(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	// Critical (95) decays slowly into the 80..89 band: still Critical there.
	observeAll(e, t0, domain.ShadowCopyDeleteCmd, domain.MassFileModification, domain.ExtensionChangeBurst)
	for _, s := range []int{8, 9, 10} {
		if a := e.Evaluate(t0.Add(time.Duration(s) * time.Second)); a.Level != domain.LevelCritical {
			t.Fatalf("t+%ds: %+v", s, a)
		}
	}
}

func TestRisingIsImmediate(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := e.Observe(sig(domain.IntelHashMatch, t0), t0)
	if a.Level != domain.LevelHigh || !a.Changed || a.Previous != domain.LevelLow {
		t.Fatalf("rise must be immediate: %+v", a)
	}
}

func TestOldSignalsPrunedFromWindow(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	e.Observe(sig(domain.IntelHashMatch, t0), t0)
	late := t0.Add(10 * time.Minute)
	a := e.Observe(sig(domain.BackupServiceStopped, late), late)
	if a.Score != 36 {
		t.Fatalf("only the fresh signal counts, got %d", a.Score)
	}
}

// A degraded sensor is a weak hint, not an alarm: however many arrive, alone
// they never reach High.
func TestSensorDegradedAloneNeverReachesHigh(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	var a domain.Assessment
	for range 200 {
		a = e.Observe(sig(domain.SensorDegraded, t0), t0)
	}
	if a.Score == 0 || a.Level >= domain.LevelHigh {
		t.Fatalf("sensor_degraded alone: score=%d level=%v", a.Score, a.Level)
	}
}

func TestDefenseEvasionIsSabotageFamilyBelowCriticalAlone(t *testing.T) {
	t.Parallel()
	e := domain.NewEngine(domain.DefaultConfig())
	a := observeAll(e, t0, domain.DefenseEvasion, domain.DefenseEvasion)
	if a.Score == 0 || a.Level >= domain.LevelCritical {
		t.Fatalf("defense_evasion alone: score=%d level=%v", a.Score, a.Level)
	}
}

func TestEvidenceIsBounded(t *testing.T) {
	t.Parallel()
	long := string(make([]rune, 1000))
	kv := []string{"count", "250", "folders", "7", long, "x", "k", long}
	for i := 0; i < 40; i++ {
		kv = append(kv, "key"+string(rune('a'+i%26))+string(rune('a'+i/26)), "v")
	}
	ev := domain.NewEvidence(kv...)
	if ev["count"] != "250" || ev["folders"] != "7" {
		t.Fatalf("evidence = %v", ev)
	}
	if len(ev) > domain.MaxEvidenceKeys {
		t.Fatalf("%d keys, max %d", len(ev), domain.MaxEvidenceKeys)
	}
	for k, v := range ev {
		if len(k) > domain.MaxEvidenceKeyLen || len(v) > domain.MaxEvidenceValueLen {
			t.Fatalf("unbounded entry %q (%d) = %d bytes", k[:10], len(k), len(v))
		}
	}
	if domain.NewEvidence() != nil || domain.NewEvidence("odd") != nil {
		t.Fatal("empty or unpaired input must give nil evidence")
	}
}
