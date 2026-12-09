package domain

import (
	"math"
	"time"
)

// Level is a named risk level.
type Level int

// Risk levels, ordered.
const (
	LevelLow Level = iota
	LevelMedium
	LevelHigh
	LevelCritical
)

func (l Level) String() string {
	switch l {
	case LevelLow:
		return "low"
	case LevelMedium:
		return "medium"
	case LevelHigh:
		return "high"
	case LevelCritical:
		return "critical"
	}
	return "unknown"
}

// MediumThreshold is embedded in the agent: policy cannot move it.
const MediumThreshold = 40

// Config holds the scoring parameters that come from the policy.
type Config struct {
	Weights  map[SignalType]Weight
	Window   time.Duration // W: signals older than this are dropped
	HalfLife time.Duration // H: signal weight halves every H
	High     int
	Critical int
	// HysteresisMargin and HysteresisHold: leaving a level needs the score
	// below threshold-margin for the whole hold time.
	HysteresisMargin int
	HysteresisHold   time.Duration
}

// DefaultConfig returns the design defaults (4.3).
func DefaultConfig() Config {
	return Config{
		Weights:          DefaultWeights(),
		Window:           300 * time.Second,
		HalfLife:         60 * time.Second,
		High:             70,
		Critical:         90,
		HysteresisMargin: 10,
		HysteresisHold:   120 * time.Second,
	}
}

// LevelFor maps a score to its level, with no hysteresis.
func (c Config) LevelFor(score int) Level {
	switch {
	case score >= c.Critical:
		return LevelCritical
	case score >= c.High:
		return LevelHigh
	case score >= MediumThreshold:
		return LevelMedium
	}
	return LevelLow
}

// floor is the score at which a level starts.
func (c Config) floor(l Level) int {
	switch l {
	case LevelCritical:
		return c.Critical
	case LevelHigh:
		return c.High
	case LevelMedium:
		return MediumThreshold
	}
	return 0
}

// Contribution is the combined weight of one signal type in the window.
type Contribution struct {
	Type SignalType
	P    float64
}

// Assessment is the engine output for one evaluation.
type Assessment struct {
	At    time.Time
	Score int
	Level Level
	// Previous is the level before this evaluation; Changed is true when it
	// differs, which is when a decision must be emitted.
	Previous Level
	Changed  bool
	// Direct is true while a non-allowed canary touch is inside the window.
	Direct bool
	// PID is the attributed process: the canary toucher if any, otherwise
	// the strongest attributed signal. 0 means no attribution.
	PID uint32
	// Image is the image of PID, when known.
	Image         string
	Contributions []Contribution
}

type observed struct {
	typ   SignalType
	at    time.Time
	pid   uint32
	image string
	p     float64
}

// Engine is the pure scoring engine. It does no I/O and takes time as an
// argument; it is not safe for concurrent use (one goroutine owns it).
type Engine struct {
	cfg        Config
	signals    []observed
	level      Level
	lowerSince time.Time // zero when no hold is running
}

// NewEngine builds an engine from cfg.
func NewEngine(cfg Config) *Engine { return &Engine{cfg: cfg} }

// Reconfigure swaps the scoring parameters without losing accumulated state:
// the signals in the window, the current level and the hysteresis hold are
// kept. Signals of a type the new config no longer has are dropped. Weights
// caps, thresholds, window and half-life apply from the next evaluation.
func (e *Engine) Reconfigure(cfg Config) {
	e.cfg = cfg
	kept := e.signals[:0]
	for _, s := range e.signals {
		if _, ok := cfg.Weights[s.typ]; ok {
			kept = append(kept, s)
		}
	}
	e.signals = kept
}

// Observe records a signal and re-evaluates at now.
func (e *Engine) Observe(s Signal, now time.Time) Assessment {
	if p, ok := e.signalP(s); ok {
		e.signals = append(e.signals, observed{typ: s.Type, at: s.At, pid: s.PID, image: s.Image, p: p})
	}
	return e.Evaluate(now)
}

// signalP is the base probability of a signal before decay. Allowed
// processes and unknown types contribute nothing.
func (e *Engine) signalP(s Signal) (float64, bool) {
	if s.Allowed {
		return 0, false
	}
	w, ok := e.cfg.Weights[s.Type]
	if !ok {
		return 0, false
	}
	if s.Severity != 0 {
		w.Severity = s.Severity
	}
	if s.Confidence != 0 {
		w.Confidence = s.Confidence
	}
	p := w.P()
	return p, p > 0
}

// Evaluate computes the assessment at now, applying decay and hysteresis.
func (e *Engine) Evaluate(now time.Time) Assessment {
	e.prune(now)

	perType := map[SignalType]float64{} // running product of (1 - p_i)
	var order []SignalType
	var canaryPID, bestPID uint32
	var canaryImage, bestImage string
	var canaryAt time.Time
	var bestP float64
	direct := false
	for _, s := range e.signals {
		p := s.p * e.decay(now.Sub(s.at))
		if _, seen := perType[s.typ]; !seen {
			perType[s.typ] = 1
			order = append(order, s.typ)
		}
		perType[s.typ] *= 1 - p
		if s.typ == CanaryModified {
			direct = true
			if s.at.After(canaryAt) || canaryAt.IsZero() {
				canaryAt, canaryPID, canaryImage = s.at, s.pid, s.image
			}
		} else if s.pid != 0 && p > bestP {
			bestP, bestPID, bestImage = p, s.pid, s.image
		}
	}

	// Types combine inside their family (noisy-OR, each type capped), the
	// family is capped at its strongest member's cap, and families combine
	// into the host score. The canary family is uncapped.
	familyMiss := map[Family]float64{}
	familyCap := map[Family]float64{}
	var families []Family
	contribs := make([]Contribution, 0, len(order))
	for _, typ := range order {
		pk := 1 - perType[typ]
		fam := typ.Family()
		if typ != CanaryModified { // the canary trigger is uncapped
			pk = math.Min(e.cfg.Weights[typ].Cap, pk)
			familyCap[fam] = math.Max(familyCap[fam], e.cfg.Weights[typ].Cap)
		}
		contribs = append(contribs, Contribution{Type: typ, P: pk})
		if _, seen := familyMiss[fam]; !seen {
			familyMiss[fam] = 1
			families = append(families, fam)
		}
		familyMiss[fam] *= 1 - pk
	}
	hostMiss := 1.0
	witnesses := 0
	for _, fam := range families {
		pf := 1 - familyMiss[fam]
		if fam != FamilyCanary {
			pf = math.Min(familyCap[fam], pf)
		}
		if pf > 0 {
			witnesses++
		}
		hostMiss *= 1 - pf
	}
	// The epsilon keeps exact halves (76.5) from rounding down on float noise.
	score := int(math.Round(100*(1-hostMiss) + 1e-9))
	score = min(max(score, 0), 100)
	// Critical needs two distinct families, or a canary touch.
	if !direct && witnesses < 2 {
		score = min(score, e.cfg.Critical-1)
	}

	prev := e.level
	e.level = e.applyHysteresis(score, now)

	pid, image := bestPID, bestImage
	if canaryPID != 0 {
		pid, image = canaryPID, canaryImage
	}
	return Assessment{
		At: now, Score: score, Level: e.level, Previous: prev, Changed: e.level != prev,
		Direct: direct, PID: pid, Image: image, Contributions: contribs,
	}
}

func (e *Engine) applyHysteresis(score int, now time.Time) Level {
	raw := e.cfg.LevelFor(score)
	if raw >= e.level {
		e.lowerSince = time.Time{}
		return raw
	}
	if score >= e.cfg.floor(e.level)-e.cfg.HysteresisMargin {
		e.lowerSince = time.Time{}
		return e.level
	}
	if e.lowerSince.IsZero() {
		e.lowerSince = now
	}
	if now.Sub(e.lowerSince) < e.cfg.HysteresisHold {
		return e.level
	}
	// Hold elapsed: step down while the score is below each level's band.
	lvl := e.level
	for lvl > raw && score < e.cfg.floor(lvl)-e.cfg.HysteresisMargin {
		lvl--
	}
	e.lowerSince = time.Time{}
	return lvl
}

func (e *Engine) decay(age time.Duration) float64 {
	if age <= 0 {
		return 1
	}
	return math.Pow(0.5, float64(age)/float64(e.cfg.HalfLife))
}

func (e *Engine) prune(now time.Time) {
	kept := e.signals[:0]
	for _, s := range e.signals {
		if now.Sub(s.at) <= e.cfg.Window {
			kept = append(kept, s)
		}
	}
	e.signals = kept
}
