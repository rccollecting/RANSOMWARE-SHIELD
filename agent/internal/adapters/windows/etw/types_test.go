//go:build windows

package etw

import (
	"testing"
	"unsafe"
)

func TestStructSizesMatchWin64ABI(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout assertions are for 64-bit")
	}
	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"WNODE_HEADER", unsafe.Sizeof(wnodeHeader{}), 48},
		{"EVENT_TRACE_PROPERTIES", unsafe.Sizeof(eventTraceProperties{}), 120},
		{"EVENT_HEADER", unsafe.Sizeof(eventHeader{}), 80},
		{"EVENT_RECORD", unsafe.Sizeof(eventRecord{}), 112},
		{"EVENT_TRACE", unsafe.Sizeof(eventTrace{}), 88},
		{"TRACE_LOGFILE_HEADER", unsafe.Sizeof(traceLogfileHeader{}), 280},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s size = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestNewPropertiesBoundsBuffersAndSetsFlush(t *testing.T) {
	cfg := Config{Name: "RansomwareShield-RT"}.withDefaults()
	p := newProperties(cfg)

	if p.props.LogFileMode != eventTraceRealTimeMode {
		t.Errorf("LogFileMode = %#x, want real time only", p.props.LogFileMode)
	}
	if p.props.FlushTimer != 1 {
		t.Errorf("FlushTimer = %d, want 1 s", p.props.FlushTimer)
	}
	if p.props.MaximumBuffers == 0 || p.props.MaximumBuffers > 32 {
		t.Errorf("MaximumBuffers = %d, want bounded 1..32", p.props.MaximumBuffers)
	}
	if p.props.MinimumBuffers > p.props.MaximumBuffers {
		t.Errorf("min buffers %d > max %d", p.props.MinimumBuffers, p.props.MaximumBuffers)
	}
	if p.props.Wnode.Flags != wnodeFlagTracedGUID {
		t.Errorf("Wnode.Flags = %#x", p.props.Wnode.Flags)
	}
	if got := uintptr(p.props.Wnode.BufferSize); got != unsafe.Sizeof(*p) {
		t.Errorf("Wnode.BufferSize = %d, want %d", got, unsafe.Sizeof(*p))
	}
	if p.props.LoggerNameOffset != uint32(unsafe.Sizeof(eventTraceProperties{})) {
		t.Errorf("LoggerNameOffset = %d", p.props.LoggerNameOffset)
	}
}

func TestConfigDefaultsKeepExplicitValues(t *testing.T) {
	c := Config{Name: "x", FlushSeconds: 3, MaxBuffers: 8}.withDefaults()
	if c.FlushSeconds != 3 || c.MaxBuffers != 8 {
		t.Fatalf("explicit values overwritten: %+v", c)
	}
	if c.BufferKB == 0 || c.MinBuffers == 0 {
		t.Fatalf("defaults not applied: %+v", c)
	}
}

func TestSessionNameValidation(t *testing.T) {
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'a'
	}
	if err := (Config{Name: string(long)}).validate(); err == nil {
		t.Fatal("expected error for oversized session name")
	}
	if err := (Config{}).validate(); err == nil {
		t.Fatal("expected error for empty session name")
	}
	if err := (Config{Name: "RansomwareShield-RT"}).validate(); err != nil {
		t.Fatalf("valid name rejected: %v", err)
	}
}
