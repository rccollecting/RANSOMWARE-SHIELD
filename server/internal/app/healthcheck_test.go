package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type pingFn func(context.Context) error

func (f pingFn) Ping(ctx context.Context) error { return f(ctx) }

func TestHealthCheckAgainstALiveServer(t *testing.T) {
	srv := httptest.NewServer(NewHandler(pingFn(func(context.Context) error { return nil })))
	defer srv.Close()
	if err := HealthCheck(context.Background(), strings.TrimPrefix(srv.URL, "http://"), time.Second); err != nil {
		t.Fatalf("healthy server: %v", err)
	}
}

func TestHealthCheckFailsOnBadStatusAndUnreachable(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer bad.Close()
	if err := HealthCheck(context.Background(), strings.TrimPrefix(bad.URL, "http://"), time.Second); err == nil {
		t.Error("a 500 on /healthz must fail the check")
	}
	if err := HealthCheck(context.Background(), "127.0.0.1:1", 500*time.Millisecond); err == nil {
		t.Error("an unreachable server must fail the check")
	}
}

func TestHealthCheckAddressForms(t *testing.T) {
	cases := map[string]string{":8080": "127.0.0.1:8080", "0.0.0.0:9": "127.0.0.1:9", "[::]:9": "127.0.0.1:9", "10.0.0.5:7": "10.0.0.5:7"}
	for in, want := range cases {
		if got := healthTarget(in); got != want {
			t.Errorf("healthTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAllReadyReportsTheFirstFailingDependency(t *testing.T) {
	ok := pingFn(func(context.Context) error { return nil })
	down := pingFn(func(context.Context) error { return errors.New("nats down") })
	if err := AllReady(ok, ok).Ping(context.Background()); err != nil {
		t.Errorf("all up: %v", err)
	}
	if err := AllReady(ok, down).Ping(context.Background()); err == nil {
		t.Error("a dependency down must make readiness fail")
	}
}
