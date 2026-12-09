package app_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

// tracesDir is agent/testdata/traces, relative to this package.
const tracesDir = "../../testdata/traces"

func loadCorpus(t *testing.T) []app.Trace {
	t.Helper()
	traces, err := app.LoadTraces(os.DirFS(tracesDir), ".")
	if err != nil {
		t.Fatalf("load traces: %v", err)
	}
	return traces
}

func replayAll(traces []app.Trace, cfg domain.Config) []app.ReplayResult {
	out := make([]app.ReplayResult, 0, len(traces))
	for _, tr := range traces {
		out = append(out, app.Replay(tr, cfg, domain.DefaultPolicy()))
	}
	return out
}

func TestCorpusHasTheRequiredScenarios(t *testing.T) {
	t.Parallel()
	have := map[string]bool{}
	for _, tr := range loadCorpus(t) {
		have[tr.Name] = tr.Malicious
	}
	for _, name := range []string{
		"benign_backup", "benign_windows_update", "benign_compilation",
		"benign_7zip_extraction", "benign_onedrive_sync", "benign_sensor_degraded_flood",
	} {
		if mal, ok := have[name]; !ok || mal {
			t.Errorf("missing benign trace %s", name)
		}
	}
	for _, name := range []string{"malicious_ransim_chain", "malicious_canary", "malicious_fast_encrypt", "malicious_note_and_log_clear"} {
		if mal, ok := have[name]; !ok || !mal {
			t.Errorf("missing malicious trace %s", name)
		}
	}
}

// The gate keeps the hard workloads: a build and a OneDrive sync emit file
// mass modification AND extension bursts from the same process. They must be
// in the corpus and must not be tuned away.
func TestHardBenignWorkloadsEmitBothFileActivityTypes(t *testing.T) {
	t.Parallel()
	for _, tr := range loadCorpus(t) {
		if tr.Name != "benign_compilation" && tr.Name != "benign_onedrive_sync" {
			continue
		}
		pids := map[domain.SignalType]uint32{}
		for _, s := range tr.Signals {
			pids[s.Type] = s.PID
		}
		mass, burst := pids[domain.MassFileModification], pids[domain.ExtensionChangeBurst]
		if mass == 0 || burst == 0 || mass != burst {
			t.Errorf("%s must emit both file activity types from one process: %v", tr.Name, pids)
		}
	}
}

// This is the CI gate: it runs in the normal go test. It fails when a change
// to weights, caps, decay or thresholds makes a benign workload reach
// Critical, or stops a malicious trace from reaching it.
func TestReplayGateWithDefaultPolicy(t *testing.T) {
	t.Parallel()
	results := replayAll(loadCorpus(t), domain.DefaultPolicyDoc().Config())
	for _, r := range results {
		t.Logf("%-26s malicious=%-5v signals=%3d max=%3d %-8v critical=%v", r.Name, r.Malicious, r.Signals, r.MaxScore, r.MaxLevel, r.Critical)
	}
	if err := app.Gate(results, 0); err != nil {
		t.Fatal(err)
	}
}

func TestMaliciousTracesReachCriticalFast(t *testing.T) {
	t.Parallel()
	for _, r := range replayAll(loadCorpus(t), domain.DefaultConfig()) {
		if r.Malicious && r.TimeToCritical > 30*time.Second {
			t.Errorf("%s took %v to reach Critical", r.Name, r.TimeToCritical)
		}
	}
}

func TestReplayInShadowNeverExecutesAnything(t *testing.T) {
	t.Parallel()
	for _, r := range replayAll(loadCorpus(t), domain.DefaultConfig()) {
		if r.Executable != 0 {
			t.Errorf("%s: shadow mode produced %d executable actions", r.Name, r.Executable)
		}
	}
}

// The gate must actually bite: loosen the engine and a benign trace crosses
// Critical, so Gate reports it.
func TestGateFailsWhenScoringBecomesTooLoose(t *testing.T) {
	t.Parallel()
	cfg := domain.DefaultConfig()
	cfg.High, cfg.Critical = 40, 60
	err := app.Gate(replayAll(loadCorpus(t), cfg), 0)
	if err == nil || !strings.Contains(err.Error(), "benign") {
		t.Fatalf("a loose engine must fail the false-positive gate, got %v", err)
	}
}

func TestGateFailsWhenScoringBecomesTooDeaf(t *testing.T) {
	t.Parallel()
	cfg := domain.DefaultConfig()
	cfg.High, cfg.Critical = 99, 100
	delete(cfg.Weights, domain.ShadowCopyDeleteCmd)
	err := app.Gate(replayAll(loadCorpus(t), cfg), 0)
	if err == nil || !strings.Contains(err.Error(), "malicious") {
		t.Fatalf("a deaf engine must fail the detection gate, got %v", err)
	}
}

func TestGateRejectsAnEmptyCorpus(t *testing.T) {
	t.Parallel()
	if err := app.Gate(nil, 0); err == nil {
		t.Fatal("an empty corpus must not pass the gate")
	}
}

func TestParseTrace(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ok := `{"at_ms":0,"type":"mass_file_modification","pid":7,"image":"a.exe"}` + "\n" +
		`{"at_ms":1500,"type":"ransom_note_created","pid":7,"image":"a.exe","confidence":0.3,"allowed":true}` + "\n"
	sigs, err := app.ParseTrace(strings.NewReader(ok), start)
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 2 || !sigs[1].At.Equal(start.Add(1500*time.Millisecond)) ||
		sigs[1].Confidence != 0.3 || !sigs[1].Allowed || sigs[0].PID != 7 {
		t.Fatalf("parsed %+v", sigs)
	}

	bad := map[string]string{
		"unknown signal type": `{"at_ms":0,"type":"made_up"}`,
		"unknown field":       `{"at_ms":0,"type":"agent_tamper","bogus":1}`,
		"time goes backwards": `{"at_ms":5,"type":"agent_tamper"}` + "\n" + `{"at_ms":1,"type":"agent_tamper"}`,
		"negative time":       `{"at_ms":-1,"type":"agent_tamper"}`,
		"not json":            `nope`,
	}
	for name, in := range bad {
		if _, err := app.ParseTrace(strings.NewReader(in), start); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}
