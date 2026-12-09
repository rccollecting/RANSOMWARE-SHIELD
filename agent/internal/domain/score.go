package domain

import (
	"math"
	"sort"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Assessment es la evaluación del host después de observar una señal o de
// un tick del reloj (design §12: Engine.Observe devuelve Assessment).
type Assessment struct {
	TS              time.Time
	Score           int
	Level           shieldv1.Level
	PrevLevel       shieldv1.Level
	Changed         bool // hubo cambio de nivel: solo entonces se emite decisión
	Contributors    []shieldv1.Contributor
	AttributedPID   uint32
	AttributedImage string
	CanaryTrigger   bool             // disparo directo del canario no permitido
	Signal          *shieldv1.Signal // la señal ya puntuada (nil en un tick)
}

type liveSignal struct {
	ts      time.Time
	typ     shieldv1.SignalType
	variant string
	pid     uint32
	image   string
}

// Engine es el motor de score (design §4.3). No es seguro para uso
// concurrente: lo maneja UNA goroutine del pipeline.
type Engine struct {
	policy     shieldv1.Policy
	hostID     string
	live       []liveSignal
	level      shieldv1.Level
	belowSince time.Time
	max        MaxTracker
	last       Assessment
}

// NewEngine arma el motor con la política vigente. hostID es el agent id
// (alcance de la allowlist por host).
func NewEngine(p shieldv1.Policy, hostID string) *Engine {
	return &Engine{policy: p, hostID: hostID, level: shieldv1.LevelNone}
}

// SetPolicy cambia la política en caliente. Las señales vivas se recalculan
// con los pesos nuevos en el próximo cálculo; el permiso de allowlist de
// cada señal queda el que tenía al observarla.
func (e *Engine) SetPolicy(p shieldv1.Policy) { e.policy = p }

// Policy devuelve la política que usa el motor.
func (e *Engine) Policy() shieldv1.Policy { return e.policy }

// Level devuelve el nivel actual (con histéresis).
func (e *Engine) Level() shieldv1.Level { return e.level }

// Last devuelve la última evaluación.
func (e *Engine) Last() Assessment { return e.last }

// Max24h devuelve el máximo score local de las últimas 24 h y su hora.
func (e *Engine) Max24h(now time.Time) (int, time.Time) { return e.max.Max(now) }

// MaxPoints exporta el estado del máximo de 24 h para persistirlo.
func (e *Engine) MaxPoints() []ScorePoint { return e.max.Points() }

// RestoreMax restaura el máximo de 24 h guardado (al reiniciar el agente).
func (e *Engine) RestoreMax(points []ScorePoint) { e.max.Restore(points) }

func (e *Engine) halfLife() time.Duration {
	if h := e.policy.Decay.HalfLifeSeconds; h > 0 {
		return time.Duration(h) * time.Second
	}
	return defaultHalfLife
}

func (e *Engine) window() time.Duration {
	if w := e.policy.Decay.WindowSeconds; w > 0 {
		return time.Duration(w) * time.Second
	}
	return defaultWindow
}

// decay devuelve 0.5^(edad/H).
func (e *Engine) decay(age time.Duration) float64 {
	if age <= 0 {
		return 1
	}
	return math.Pow(0.5, age.Seconds()/e.halfLife().Seconds())
}

// Observe incorpora una señal enriquecida y devuelve la evaluación del host.
// Completa Severity, Confidence, P y Allowed de la señal: lo que diga el
// sensor sobre Allowed se ignora, la allowlist la decide el dominio.
func (e *Engine) Observe(s shieldv1.Signal, now time.Time) Assessment {
	if s.TS.IsZero() || s.TS.After(now) {
		s.TS = now
	}
	age := now.Sub(s.TS)
	variant := s.Detail["variant"]

	entry, allowed := MatchAllowlist(e.policy.Allowlist, e.hostID, s, now)
	s.Allowed = allowed
	if allowed {
		s.Detail = withDetail(s.Detail, "allowlist_id", entry.ID)
	}
	w, known := WeightFor(e.policy, s.Type, variant)
	s.Severity, s.Confidence = w.Severity, w.Confidence
	p := w.P() * e.decay(age)
	if allowed || !known || age > e.window() {
		p = 0
	}
	s.P = round4(p)

	if p > 0 {
		e.add(liveSignal{ts: s.TS, typ: s.Type, variant: variant, pid: s.PID, image: s.Image})
	}
	trigger := s.Type == shieldv1.SigCanaryModified && p > 0
	a := e.assess(now, trigger)
	a.Signal = &s
	return a
}

// Tick recalcula el score con el decaimiento (sin señal nueva). Es lo que
// hace bajar el nivel cuando se cumple la histéresis.
func (e *Engine) Tick(now time.Time) Assessment { return e.assess(now, false) }

func (e *Engine) add(ls liveSignal) {
	e.live = append(e.live, ls)
	if len(e.live) > MaxSignalsInWindow {
		// Descarta las más viejas: el tipo ya está saturado en su tope.
		drop := len(e.live) - MaxSignalsInWindow
		e.live = append(e.live[:0], e.live[drop:]...)
	}
}

func (e *Engine) prune(now time.Time) {
	w := e.window()
	kept := e.live[:0]
	for _, ls := range e.live {
		if now.Sub(ls.ts) <= w {
			kept = append(kept, ls)
		}
	}
	e.live = kept
}

// compute aplica §4.3: p_i con decaimiento, P_k = min(tope_k, 1 − Π(1 − p_i))
// y score = round(100 × (1 − Π_k (1 − P_k))).
func (e *Engine) compute(now time.Time) (int, []shieldv1.Contributor, uint32, string) {
	e.prune(now)
	type acc struct {
		prod float64
		n    int
	}
	byType := map[shieldv1.SignalType]*acc{}
	var bestP float64
	var bestTS time.Time
	var attrPID uint32
	var attrImage string
	for _, ls := range e.live {
		w, ok := WeightFor(e.policy, ls.typ, ls.variant)
		if !ok {
			continue
		}
		p := w.P() * e.decay(now.Sub(ls.ts))
		if p <= 0 {
			continue
		}
		if p > 1 {
			p = 1
		}
		a := byType[ls.typ]
		if a == nil {
			a = &acc{prod: 1}
			byType[ls.typ] = a
		}
		a.prod *= 1 - p
		a.n++
		if ls.pid != 0 && (p > bestP || (p == bestP && ls.ts.After(bestTS))) {
			bestP, bestTS, attrPID, attrImage = p, ls.ts, ls.pid, ls.image
		}
	}
	host := 1.0
	contribs := make([]shieldv1.Contributor, 0, len(byType))
	for t, a := range byType {
		pk := 1 - a.prod
		if c := CapFor(e.policy, t); pk > c {
			pk = c
		}
		host *= 1 - pk
		contribs = append(contribs, shieldv1.Contributor{Type: t, P: round4(pk), N: a.n})
	}
	sort.Slice(contribs, func(i, j int) bool {
		if contribs[i].P != contribs[j].P {
			return contribs[i].P > contribs[j].P
		}
		return contribs[i].Type < contribs[j].Type
	})
	return roundScore(1 - host), contribs, attrPID, attrImage
}

func (e *Engine) assess(now time.Time, canaryTrigger bool) Assessment {
	score, contribs, pid, image := e.compute(now)
	if canaryTrigger {
		score = 100 // disparo directo, sin topes (§4.3 punto 4)
	}
	prev := e.level
	next := e.nextLevel(score, now)
	e.level = next
	e.max.Record(now, score)
	a := Assessment{
		TS: now, Score: score, Level: next, PrevLevel: prev, Changed: next != prev,
		Contributors: contribs, AttributedPID: pid, AttributedImage: image,
		CanaryTrigger: canaryTrigger,
	}
	e.last = a
	return a
}

// Threshold devuelve el umbral inferior de un nivel según la política.
func Threshold(p shieldv1.Policy, l shieldv1.Level) int {
	switch l {
	case shieldv1.LevelMedium:
		return MediumThreshold
	case shieldv1.LevelHigh:
		if p.Thresholds.High > 0 {
			return p.Thresholds.High
		}
		return 70
	case shieldv1.LevelCritical:
		if p.Thresholds.Critical > 0 {
			return p.Thresholds.Critical
		}
		return 90
	default:
		return 0
	}
}

// LevelFor mapea un score a su nivel sin histéresis.
func LevelFor(p shieldv1.Policy, score int) shieldv1.Level {
	switch {
	case score >= Threshold(p, shieldv1.LevelCritical):
		return shieldv1.LevelCritical
	case score >= Threshold(p, shieldv1.LevelHigh):
		return shieldv1.LevelHigh
	case score >= MediumThreshold:
		return shieldv1.LevelMedium
	default:
		return shieldv1.LevelNone
	}
}

var levelsByRank = []shieldv1.Level{shieldv1.LevelNone, shieldv1.LevelMedium, shieldv1.LevelHigh, shieldv1.LevelCritical}

// nextLevel aplica la histéresis: subir es inmediato; bajar exige
// score < umbral(nivel actual) − 10 durante 120 s seguidos. Al bajar, cae al
// nivel más alto cuya banda de histéresis todavía contiene al score.
func (e *Engine) nextLevel(score int, now time.Time) shieldv1.Level {
	cur := e.level
	raw := LevelFor(e.policy, score)
	if raw.Rank() >= cur.Rank() {
		e.belowSince = time.Time{}
		return raw
	}
	if score >= Threshold(e.policy, cur)-HysteresisMargin {
		e.belowSince = time.Time{}
		return cur
	}
	if e.belowSince.IsZero() {
		e.belowSince = now
	}
	if now.Sub(e.belowSince) < HysteresisHold {
		return cur
	}
	e.belowSince = time.Time{}
	for r := cur.Rank() - 1; r >= 1; r-- {
		l := levelsByRank[r]
		if score >= Threshold(e.policy, l)-HysteresisMargin {
			return l
		}
	}
	return shieldv1.LevelNone
}

// roundScore pasa de [0,1] a 0..100. El épsilon evita que 76.4999999 (por
// representación binaria de 0.765) redondee para abajo.
func roundScore(x float64) int {
	s := int(math.Floor(100*x + 0.5 + 1e-9))
	if s < 0 {
		return 0
	}
	if s > 100 {
		return 100
	}
	return s
}

func round4(x float64) float64 { return math.Round(x*1e4) / 1e4 }

// withDetail devuelve una copia de d con k=v (no muta el mapa del sensor).
func withDetail(d map[string]string, k, v string) map[string]string {
	out := make(map[string]string, len(d)+1)
	for kk, vv := range d {
		out[kk] = vv
	}
	out[k] = v
	return out
}
