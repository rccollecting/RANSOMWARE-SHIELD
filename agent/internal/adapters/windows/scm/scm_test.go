package scm_test

import (
	"context"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/scm"
	"ransomware-shield/agent/internal/domain"
)

func TestStopOfWatchedServiceSignals(t *testing.T) {
	d := scm.NewDetector([]string{"VSS", "WinDefend"}, nil)
	at := time.Unix(5, 0)
	if _, ok := d.Observe("VSS", scm.Running, at); ok {
		t.Fatal("baseline must not signal")
	}
	s, ok := d.Observe("VSS", scm.Stopped, at)
	if !ok || s.Type != domain.BackupServiceStopped {
		t.Fatalf("got %+v %v", s, ok)
	}
	if _, ok := d.Observe("VSS", scm.Stopped, at); ok {
		t.Fatal("no repeat while stopped")
	}
}

func TestUnwatchedServiceIgnored(t *testing.T) {
	d := scm.NewDetector([]string{"VSS"}, nil)
	d.Observe("Spooler", scm.Running, time.Now())
	if _, ok := d.Observe("Spooler", scm.Stopped, time.Now()); ok {
		t.Fatal("unwatched service must not signal")
	}
}

func TestAllowlistedMaintenanceSuppresses(t *testing.T) {
	d := scm.NewDetector([]string{"VSS"}, func(string) bool { return true })
	d.Observe("VSS", scm.Running, time.Now())
	if _, ok := d.Observe("VSS", scm.Stopped, time.Now()); ok {
		t.Fatal("allowlisted maintenance must not signal")
	}
}

func TestSourcePolls(t *testing.T) {
	calls := 0
	src := scm.Source{
		Services: []string{"VSS"},
		Interval: time.Millisecond,
		Query: func(context.Context, string) (scm.State, error) {
			calls++
			if calls == 1 {
				return scm.Running, nil
			}
			return scm.Stopped, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out := make(chan domain.Signal, 2)
	go func() { _ = src.Run(ctx, out) }()
	select {
	case s := <-out:
		if s.Type != domain.BackupServiceStopped {
			t.Fatal(s.Type)
		}
	case <-ctx.Done():
		t.Fatal("no signal")
	}
}
