package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// DefaultHeartbeatMissLimit is how many heartbeats in a row may be missing
// before a host is "sin contacto".
const DefaultHeartbeatMissLimit = 4

// Job is one periodic task run for each tenant.
type Job struct {
	Name string
	Run  func(ctx context.Context, tenant string, now time.Time) error
}

// HeartbeatSweeper marks hosts that went silent.
type HeartbeatSweeper interface {
	SweepLostHeartbeats(ctx context.Context, tenant string, cutoff, now time.Time) (int, error)
}

// HeartbeatLostJob marks "sin contacto" the hosts silent for missLimit beats
// and records a server-side heartbeat_lost signal for each.
func HeartbeatLostJob(s HeartbeatSweeper, interval time.Duration, missLimit int) Job {
	return Job{Name: "heartbeat_lost", Run: func(ctx context.Context, tenant string, now time.Time) error {
		_, err := s.SweepLostHeartbeats(ctx, tenant, now.Add(-time.Duration(missLimit)*interval), now)
		return err
	}}
}

// Worker runs Jobs for every tenant on a timer. The clock is injected. Each
// job acts on one tenant at a time, inside that tenant's WithTenantTx.
type Worker struct {
	Tenants  func(ctx context.Context) ([]string, error)
	Jobs     []Job
	Now      func() time.Time
	Interval time.Duration
	Log      *slog.Logger
}

func (w *Worker) log() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.Default()
}

// RunOnce runs every job for every tenant. A failure is reported at the end
// but never stops the other jobs or tenants.
func (w *Worker) RunOnce(ctx context.Context) error {
	tenants, err := w.Tenants(ctx)
	if err != nil {
		return fmt.Errorf("list tenants: %w", err)
	}
	now := w.Now()
	var errs []error
	for _, tenant := range tenants {
		for _, job := range w.Jobs {
			if err := job.Run(ctx, tenant, now); err != nil {
				w.log().Error("worker job failed", "job", job.Name, "tenant", tenant, "err", err)
				errs = append(errs, fmt.Errorf("%s: %w", job.Name, err))
			}
		}
	}
	return errors.Join(errs...)
}

// Run calls RunOnce every Interval until ctx is done.
func (w *Worker) Run(ctx context.Context) {
	t := time.NewTicker(w.Interval)
	defer t.Stop()
	for {
		if err := w.RunOnce(ctx); err != nil && ctx.Err() == nil {
			w.log().Error("worker pass failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
