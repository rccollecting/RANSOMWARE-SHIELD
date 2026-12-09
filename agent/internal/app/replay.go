package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Replay de trazas (tasks 1.7): agent/testdata/traces/*.jsonl. Cada línea es
// un objeto JSON. La primera puede ser {"meta":{...}}; el resto son señales
// crudas como las emitiría un sensor, con "at" relativo al inicio:
//
//	{"meta":{"name":"backup","expect":"benign","description":"..."}}
//	{"at":"10s","type":"mass_file_modification","pid":2100,"image":"C:\\...\\x.exe","detail":{"files":"1840"}}
//
// expect es "benign" (nunca debe llegar a Critical) o "malicious" (debe
// llegar). allowlist en meta se suma a la política del replay.

// TraceMeta describe una traza.
type TraceMeta struct {
	Name        string                    `json:"name"`
	Expect      string                    `json:"expect"`
	Description string                    `json:"description"`
	HostID      string                    `json:"host_id,omitempty"`
	Allowlist   []shieldv1.AllowlistEntry `json:"allowlist,omitempty"`
}

// TraceStep es una señal de la traza con su desplazamiento.
type TraceStep struct {
	At     time.Duration
	Signal shieldv1.Signal
}

// Trace es una traza cargada.
type Trace struct {
	Meta  TraceMeta
	Steps []TraceStep
}

type traceLine struct {
	Meta        *TraceMeta          `json:"meta"`
	At          string              `json:"at"`
	Type        shieldv1.SignalType `json:"type"`
	PID         uint32              `json:"pid"`
	Image       string              `json:"image"`
	ImageSHA256 string              `json:"image_sha256"`
	Signer      string              `json:"signer"`
	Path        string              `json:"path"`
	Detail      map[string]string   `json:"detail"`
}

// LoadTrace lee una traza de disco.
func LoadTrace(path string) (Trace, error) {
	f, err := os.Open(path)
	if err != nil {
		return Trace{}, err
	}
	defer f.Close()
	t, err := ReadTrace(f)
	if err != nil {
		return Trace{}, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// ReadTrace parsea una traza JSONL.
func ReadTrace(r io.Reader) (Trace, error) {
	var t Trace
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var tl traceLine
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&tl); err != nil {
			return t, fmt.Errorf("línea %d: %w", n, err)
		}
		if tl.Meta != nil {
			t.Meta = *tl.Meta
			continue
		}
		at, err := time.ParseDuration(tl.At)
		if err != nil || at < 0 {
			return t, fmt.Errorf("línea %d: at %q inválido", n, tl.At)
		}
		if !tl.Type.Known() {
			return t, fmt.Errorf("línea %d: tipo de señal %q desconocido", n, tl.Type)
		}
		t.Steps = append(t.Steps, TraceStep{At: at, Signal: shieldv1.Signal{
			ID: fmt.Sprintf("trace-%d", n), Type: tl.Type, PID: tl.PID, Image: tl.Image,
			ImageSHA256: tl.ImageSHA256, Signer: tl.Signer, Path: tl.Path, Detail: tl.Detail,
		}})
	}
	if err := sc.Err(); err != nil {
		return t, err
	}
	if t.Meta.Expect != "benign" && t.Meta.Expect != "malicious" {
		return t, errors.New(`falta {"meta":{"expect":"benign|malicious"}}`)
	}
	sort.SliceStable(t.Steps, func(i, j int) bool { return t.Steps[i].At < t.Steps[j].At })
	return t, nil
}

// ReplayResult resume un replay.
type ReplayResult struct {
	MaxScore        int
	MaxLevel        shieldv1.Level
	FirstCriticalAt time.Duration // -1 si nunca llegó
	Decisions       []shieldv1.Decision
}

// Replay corre la traza contra el motor puro con un reloj simulado: tick
// de 1 s entre señales (decaimiento e histéresis) y 10 min de cola al final.
func Replay(t Trace, p shieldv1.Policy, start time.Time) ReplayResult {
	p.Allowlist = append(append([]shieldv1.AllowlistEntry(nil), p.Allowlist...), t.Meta.Allowlist...)
	host := t.Meta.HostID
	if host == "" {
		host = "replay-host"
	}
	e := domain.NewEngine(p, host)
	res := ReplayResult{MaxLevel: shieldv1.LevelNone, FirstCriticalAt: -1}
	handle := func(a domain.Assessment) {
		if a.Score > res.MaxScore {
			res.MaxScore = a.Score
		}
		if a.Level.Rank() > res.MaxLevel.Rank() {
			res.MaxLevel = a.Level
		}
		if a.Level == shieldv1.LevelCritical && res.FirstCriticalAt < 0 {
			res.FirstCriticalAt = a.TS.Sub(start)
		}
		if a.Changed {
			res.Decisions = append(res.Decisions,
				domain.BuildDecision(fmt.Sprintf("d%d", len(res.Decisions)+1), a, p, domain.ProfileFor(p, host), domain.KillSwitch{}))
		}
	}
	var cur time.Duration
	for _, st := range t.Steps {
		for cur+time.Second < st.At {
			cur += time.Second
			handle(e.Tick(start.Add(cur)))
		}
		cur = st.At
		s := st.Signal
		s.TS = start.Add(st.At)
		handle(e.Observe(s, start.Add(st.At)))
	}
	end := cur + 10*time.Minute
	for cur < end {
		cur += time.Second
		handle(e.Tick(start.Add(cur)))
	}
	return res
}
