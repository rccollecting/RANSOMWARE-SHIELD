package vss

import (
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

func run(seq []int) []shieldv1.Signal {
	var d DropDetector
	t0 := time.Unix(1000, 0)
	var out []shieldv1.Signal
	for i, n := range seq {
		if s, ok := d.Observe(t0.Add(time.Duration(i)*30*time.Second), n); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestDropDetector(t *testing.T) {
	cases := []struct {
		name string
		seq  []int
		want int
	}{
		{"5 a 0 (borrado total)", []int{5, 5, 0}, 1},
		{"a la mitad", []int{4, 4, 2}, 1},
		{"de a uno hasta 0", []int{3, 3, 1}, 1},
		{"copia transitoria de un backup", []int{0, 1, 1, 0}, 0},
		{"transitoria con base", []int{3, 4, 3}, 0},
		{"rotación: se borra la más vieja", []int{10, 10, 9}, 0},
		{"crece", []int{1, 2, 3}, 0},
		{"una sola señal por caída", []int{5, 0, 0, 0}, 1},
	}
	for _, c := range cases {
		got := run(c.seq)
		if len(got) != c.want {
			t.Errorf("%s: %d señales, quiero %d", c.name, len(got), c.want)
		}
	}
	s := run([]int{5, 0})[0]
	if s.Type != shieldv1.SigShadowCopyCountDrop || s.Detail["previous"] != "5" || s.Detail["current"] != "0" {
		t.Fatalf("señal = %+v", s)
	}
}

func TestBaselineWindow(t *testing.T) {
	d := DropDetector{Window: time.Hour}
	t0 := time.Unix(1000, 0)
	d.Observe(t0, 0)
	d.Observe(t0.Add(70*time.Minute), 6)
	d.Observe(t0.Add(100*time.Minute), 6)
	// Pasó más de una hora desde el 0: la base ahora es 6.
	if _, ok := d.Observe(t0.Add(110*time.Minute), 0); !ok {
		t.Fatal("caída de 6 a 0 debería disparar")
	}
}
