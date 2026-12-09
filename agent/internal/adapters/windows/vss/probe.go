// Package vss vigila la cantidad de shadow copies y emite
// shadow_copy_count_drop cuando baja de golpe (design §4.2). La regla es
// lógica pura.
package vss

import (
	"strconv"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// DropDetector compara cada muestra contra la línea de base: el mínimo de
// la última hora. Así las copias transitorias que crean los programas de
// backup durante un trabajo (N -> N+1 -> N) no disparan, y la rotación
// normal del almacenamiento (se borra la más vieja) tampoco: hace falta
// bajar al menos 2 por debajo de la base, o a la mitad, o a cero.
type DropDetector struct {
	Window  time.Duration
	samples []sample
}

type sample struct {
	ts time.Time
	n  int
}

// Observe registra una muestra y devuelve la señal si hubo caída.
func (d *DropDetector) Observe(ts time.Time, n int) (shieldv1.Signal, bool) {
	if d.Window <= 0 {
		d.Window = time.Hour
	}
	base, ok := d.baseline(ts)
	d.samples = append(d.samples, sample{ts: ts, n: n})
	if !ok || n >= base {
		return shieldv1.Signal{}, false
	}
	drop := base - n
	if drop >= 2 || n == 0 || n*2 <= base {
		return shieldv1.Signal{
			TS:   ts,
			Type: shieldv1.SigShadowCopyCountDrop,
			Detail: map[string]string{
				"previous": strconv.Itoa(base),
				"current":  strconv.Itoa(n),
			},
		}, true
	}
	return shieldv1.Signal{}, false
}

func (d *DropDetector) baseline(now time.Time) (int, bool) {
	cut := now.Add(-d.Window)
	keep := d.samples[:0]
	for _, s := range d.samples {
		if !s.ts.Before(cut) {
			keep = append(keep, s)
		}
	}
	d.samples = keep
	if len(d.samples) == 0 {
		return 0, false
	}
	m := d.samples[0].n
	for _, s := range d.samples[1:] {
		if s.n < m {
			m = s.n
		}
	}
	return m, true
}
