package vss_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/vss"
	"ransomware-shield/agent/internal/domain"
)

func TestDetectorDropToZero(t *testing.T) {
	var d vss.Detector
	at := time.Unix(100, 0)
	if _, ok := d.Observe(5, at); ok {
		t.Fatal("first observation must only set the baseline")
	}
	if _, ok := d.Observe(5, at); ok {
		t.Fatal("stable count must not signal")
	}
	s, ok := d.Observe(0, at)
	if !ok || s.Type != domain.ShadowCopyCountDrop || !s.At.Equal(at) {
		t.Fatalf("got %+v %v", s, ok)
	}
	if _, ok := d.Observe(0, at); ok {
		t.Fatal("staying at zero must not re-signal")
	}
}

func TestDetectorIncreaseResetsBaseline(t *testing.T) {
	var d vss.Detector
	d.Observe(2, time.Now())
	if _, ok := d.Observe(3, time.Now()); ok {
		t.Fatal("increase must not signal")
	}
	if _, ok := d.Observe(2, time.Now()); !ok {
		t.Fatal("3 to 2 is a drop")
	}
}

func TestSourceEmitsAndSurvivesErrors(t *testing.T) {
	var n atomic.Int32
	counts := []int{5, -1, 0}
	src := vss.Source{
		Interval: time.Millisecond,
		Count: func(context.Context) (int, error) {
			i := int(n.Add(1)) - 1
			if i >= len(counts) {
				i = len(counts) - 1
			}
			if counts[i] < 0 {
				return 0, errors.New("wmi busy")
			}
			return counts[i], nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out := make(chan domain.Signal, 4)
	go func() { _ = src.Run(ctx, out) }()
	select {
	case s := <-out:
		if s.Type != domain.ShadowCopyCountDrop {
			t.Fatalf("got %v", s.Type)
		}
	case <-ctx.Done():
		t.Fatal("no signal")
	}
}
