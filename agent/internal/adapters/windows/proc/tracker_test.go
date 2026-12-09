package proc

import (
	"testing"
	"time"
)

func TestTrackerOwnTree(t *testing.T) {
	tr := NewTracker(100)
	if !tr.OwnTree(100, 1) {
		t.Fatal("el agente mismo")
	}
	if !tr.OwnTree(200, 100) || !tr.OwnTree(300, 200) {
		t.Fatal("hijo y nieto del agente")
	}
	if tr.OwnTree(400, 50) {
		t.Fatal("proceso ajeno")
	}
	tr.Exited(200)
	if tr.OwnTree(200, 7) {
		t.Fatal("PID reutilizado después de terminar no es del agente")
	}
}

func TestTrackerEvaluatedDedupe(t *testing.T) {
	tr := NewTracker(1)
	t0 := time.Unix(1000, 0)
	tr.MarkEvaluated(42, t0)
	if !tr.Evaluated(42, t0.Add(300*time.Millisecond)) {
		t.Fatal("el segundo evento del mismo proceso debería saltearse")
	}
	if tr.Evaluated(42, t0.Add(time.Minute)) {
		t.Fatal("un PID reutilizado más tarde es otro proceso")
	}
	tr.GC(t0.Add(time.Hour))
	if tr.Evaluated(42, t0) {
		t.Fatal("GC no limpió")
	}
}

func TestTrackerAttributeService(t *testing.T) {
	tr := NewTracker(1)
	t0 := time.Unix(1000, 0)
	tr.Remember(500, `net stop VSS /y`, t0)
	tr.Remember(501, `notepad.exe`, t0)
	tr.Remember(502, `sc config wbengine start= disabled`, t0.Add(time.Second))
	if pid, ok := tr.AttributeService("VSS", t0.Add(2*time.Second)); !ok || pid != 500 {
		t.Fatalf("VSS -> %d %v", pid, ok)
	}
	if pid, ok := tr.AttributeService("wbengine", t0.Add(2*time.Second)); !ok || pid != 502 {
		t.Fatalf("wbengine -> %d %v", pid, ok)
	}
	if _, ok := tr.AttributeService("VSS", t0.Add(10*time.Minute)); ok {
		t.Fatal("atribución vencida")
	}
	if _, ok := tr.AttributeService("Spooler", t0); ok {
		t.Fatal("servicio no mencionado")
	}
}
