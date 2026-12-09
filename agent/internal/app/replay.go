package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// traceStart is the fixed origin of replayed time: traces carry offsets, so a
// replay is deterministic and independent of the wall clock.
var traceStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Trace file name prefixes. Traces are synthetic: no real malware and no
// customer data.
const (
	maliciousPrefix = "malicious_"
	traceSuffix     = ".jsonl"
)

// traceLine is one JSONL record of a trace file.
type traceLine struct {
	AtMs       int64   `json:"at_ms"`
	Type       string  `json:"type"`
	PID        uint32  `json:"pid"`
	Image      string  `json:"image"`
	Allowed    bool    `json:"allowed"`
	Severity   float64 `json:"severity"`
	Confidence float64 `json:"confidence"`
}

// Trace is a named, ordered list of signals. Malicious comes from the file
// name prefix (malicious_*.jsonl); every other trace is benign.
type Trace struct {
	Name      string
	Malicious bool
	Signals   []domain.Signal
}

// ParseTrace reads JSONL records into signals timed start + at_ms. Unknown
// fields and signal types, negative offsets and time going backwards are
// errors, so a typo in a trace cannot silently weaken the gate.
func ParseTrace(r io.Reader, start time.Time) ([]domain.Signal, error) {
	known := domain.DefaultWeights()
	var out []domain.Signal
	var last int64
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var l traceLine
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&l); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		typ := domain.SignalType(l.Type)
		if _, ok := known[typ]; !ok {
			return nil, fmt.Errorf("line %d: unknown signal type %q", n, l.Type)
		}
		if l.AtMs < 0 || l.AtMs < last {
			return nil, fmt.Errorf("line %d: at_ms %d is negative or before the previous line", n, l.AtMs)
		}
		last = l.AtMs
		out = append(out, domain.Signal{
			Type: typ, At: start.Add(time.Duration(l.AtMs) * time.Millisecond),
			PID: l.PID, Image: l.Image, Allowed: l.Allowed,
			Severity: l.Severity, Confidence: l.Confidence,
		})
	}
	return out, sc.Err()
}

// LoadTraces reads every *.jsonl in dir of fsys, sorted by name.
func LoadTraces(fsys fs.FS, dir string) ([]Trace, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Trace
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), traceSuffix) {
			continue
		}
		f, err := fsys.Open(path.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		sigs, err := ParseTrace(f, traceStart)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		name := strings.TrimSuffix(e.Name(), traceSuffix)
		out = append(out, Trace{Name: name, Malicious: strings.HasPrefix(name, maliciousPrefix), Signals: sigs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ReplayResult summarizes one replayed trace.
type ReplayResult struct {
	Name      string
	Malicious bool
	Signals   int
	MaxScore  int
	MaxLevel  domain.Level
	// Critical is true when the score ever reached the Critical level.
	Critical bool
	// TimeToCritical is the offset of the first Critical, valid if Critical.
	TimeToCritical time.Duration
	// Executable counts actions that would change the host. Shadow mode
	// must keep it at 0.
	Executable int
}

// Replay feeds the trace through the same domain code the pipeline runs
// (engine, then Decide) with time taken from the signals, so decay and
// hysteresis behave as in production but the run is synchronous and
// deterministic.
func Replay(t Trace, cfg domain.Config, p domain.Policy) ReplayResult {
	res := ReplayResult{Name: t.Name, Malicious: t.Malicious, Signals: len(t.Signals)}
	engine := domain.NewEngine(cfg)
	for _, s := range t.Signals {
		a := engine.Observe(s, s.At)
		res.MaxScore = max(res.MaxScore, a.Score)
		res.MaxLevel = max(res.MaxLevel, a.Level)
		if a.Level == domain.LevelCritical && !res.Critical {
			res.Critical = true
			res.TimeToCritical = s.At.Sub(t.Signals[0].At)
		}
		for _, act := range domain.Decide(a, p, domain.HostProfile{}, domain.KillSwitch{}) {
			if act.Executable() {
				res.Executable++
			}
		}
	}
	return res
}

// Gate is the false-positive and detection gate. It fails when the share of
// benign traces that reach Critical exceeds maxFPRate, when any malicious
// trace does not reach it, when a replay produced an executable action, or
// when the corpus lacks either kind (an empty corpus proves nothing).
func Gate(results []ReplayResult, maxFPRate float64) error {
	var benign, malicious int
	var falsePos []string
	var problems []error
	for _, r := range results {
		if r.Executable != 0 {
			problems = append(problems, fmt.Errorf("%s: %d executable actions in shadow mode", r.Name, r.Executable))
		}
		if r.Malicious {
			malicious++
			if !r.Critical {
				problems = append(problems, fmt.Errorf("malicious trace %s never reached Critical (max %d, %v)", r.Name, r.MaxScore, r.MaxLevel))
			}
			continue
		}
		benign++
		if r.Critical {
			falsePos = append(falsePos, fmt.Sprintf("%s (max %d)", r.Name, r.MaxScore))
		}
	}
	if benign == 0 || malicious == 0 {
		return fmt.Errorf("corpus needs benign and malicious traces, got %d and %d", benign, malicious)
	}
	if rate := float64(len(falsePos)) / float64(benign); rate > maxFPRate {
		problems = append(problems, fmt.Errorf("benign false-positive rate %.2f exceeds %.2f: %s",
			rate, maxFPRate, strings.Join(falsePos, ", ")))
	}
	return errors.Join(problems...)
}
