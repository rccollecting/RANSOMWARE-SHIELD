//go:build windows

package etw

import "testing"

func TestPathCacheEvictsLeastRecentlyUsedNotEverything(t *testing.T) {
	c := newPathCache(3)
	c.put(1, "a")
	c.put(2, "b")
	c.put(3, "c")
	if _, ok := c.get(1); !ok { // touch 1: 2 becomes the oldest
		t.Fatal("1 missing")
	}
	c.put(4, "d")
	if _, ok := c.get(2); ok {
		t.Error("least recently used entry 2 should have been evicted")
	}
	for _, k := range []uint64{1, 3, 4} {
		if _, ok := c.get(k); !ok {
			t.Errorf("entry %d lost; eviction must be one at a time, not a reset", k)
		}
	}
	if c.evictions != 1 || c.len() != 3 {
		t.Fatalf("evictions=%d len=%d", c.evictions, c.len())
	}
}

func TestPathCachePutOverwritesWithoutEvicting(t *testing.T) {
	c := newPathCache(2)
	c.put(1, "a")
	c.put(1, "a2")
	c.put(2, "b")
	if v, _ := c.get(1); v != "a2" || c.evictions != 0 || c.len() != 2 {
		t.Fatalf("v=%q evictions=%d len=%d", v, c.evictions, c.len())
	}
}

func TestParserKeepsActiveFileMappingUnderCreateFlood(t *testing.T) {
	p := newFileParserCap(64)
	const victim = `\Device\HarddiskVolume3\Users\a\victim.docx`
	p.Parse(fileRec(12, 7, createData(0xAAAA, 1<<24, victim)))
	write := new(fixture).u64(0).ptr(1).ptr(2).ptr(0xAAAA).ptr(0xBBBB).u32(1).u32(0).Bytes()
	// Attacker floods creates; the victim object keeps being written, so it stays hot.
	for i := 0; i < 500; i++ {
		p.Parse(fileRec(12, 8, createData(uint64(0x10000+i), 1<<24, `\Device\X\flood`)))
		ev, ok := p.Parse(fileRec(16, 7, write))
		if !ok || ev.Path != victim {
			t.Fatalf("iteration %d: write lost its path: %+v", i, ev)
		}
	}
	if p.Evictions() == 0 {
		t.Fatal("flood must have caused evictions")
	}
}

func TestParserReportsEvictionPressure(t *testing.T) {
	p := newFileParserCap(8)
	var seen []uint64
	p.SetPressureHandler(func(total uint64) { seen = append(seen, total) })
	for i := 0; i < 8+16; i++ {
		p.Parse(fileRec(12, 1, createData(uint64(i+1), 1<<24, `\Device\X\f`)))
	}
	if p.Evictions() != 16 {
		t.Fatalf("evictions = %d, want 16", p.Evictions())
	}
	// step is cap/2 = 4: callbacks at 4, 8, 12, 16 evictions
	want := []uint64{4, 8, 12, 16}
	if len(seen) != len(want) {
		t.Fatalf("pressure callbacks = %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("pressure callbacks = %v, want %v", seen, want)
		}
	}
}

func TestParserBelowCapacityReportsNoPressure(t *testing.T) {
	p := newFileParserCap(8)
	called := false
	p.SetPressureHandler(func(uint64) { called = true })
	for i := 0; i < 8; i++ {
		p.Parse(fileRec(12, 1, createData(uint64(i+1), 1<<24, `\Device\X\f`)))
	}
	if called || p.Evictions() != 0 {
		t.Fatalf("called=%v evictions=%d", called, p.Evictions())
	}
}
