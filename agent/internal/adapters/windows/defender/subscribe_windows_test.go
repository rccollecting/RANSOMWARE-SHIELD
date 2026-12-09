//go:build windows

package defender_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/defender"
	"ransomware-shield/agent/internal/domain"
)

// A host with or without Defender must never make Run block startup: it
// either subscribes (and stops on cancel) or returns ErrUnavailable.
func TestSourceRunDoesNotBlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- defender.Source{}.Run(ctx, make(chan domain.Signal, 1)) }()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, defender.ErrUnavailable) && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("unexpected: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
}
