//go:build windows && integration

package vss

import (
	"context"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// No crea ni borra shadow copies reales (eso queda para el laboratorio con
// checkpoint): verifica que la enumeración de \Device funciona y que el
// sensor sondea.
func TestCountDevicesReal(t *testing.T) {
	vols, err := countDevices("harddiskvolume")
	if err != nil {
		t.Fatal(err)
	}
	if vols == 0 {
		t.Fatal(`no se vio ningún \Device\HarddiskVolumeN`)
	}
	n, err := CountShadowCopies()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("volúmenes+copias=%d shadow copies=%d", vols, n)
}

func TestSensorProbes(t *testing.T) {
	s := New(50*time.Millisecond, nil)
	calls := 0
	seq := []int{5, 5, 0}
	s.count = func() (int, error) {
		n := seq[calls%len(seq)]
		calls++
		return n, nil
	}
	out := make(chan shieldv1.Signal, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go s.Run(ctx, out)
	select {
	case sig := <-out:
		if sig.Type != shieldv1.SigShadowCopyCountDrop || sig.Detail["previous"] != "5" {
			t.Fatalf("señal = %+v", sig)
		}
	case <-ctx.Done():
		t.Fatal("no llegó shadow_copy_count_drop")
	}
	if s.Status() != "ok" {
		t.Fatalf("status = %q", s.Status())
	}
}
