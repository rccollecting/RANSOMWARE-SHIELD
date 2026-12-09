package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakePinger struct{ err error }

func (f fakePinger) Ping(context.Context) error { return f.err }

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestHealthz(t *testing.T) {
	t.Parallel()
	h := NewHandler(fakePinger{err: errors.New("down")})
	if rec := get(h, "/healthz"); rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200 even if db is down", rec.Code)
	}
}

func TestReadyz(t *testing.T) {
	t.Parallel()
	if rec := get(NewHandler(fakePinger{}), "/readyz"); rec.Code != http.StatusOK {
		t.Fatalf("readyz ok = %d", rec.Code)
	}
	rec := get(NewHandler(fakePinger{err: errors.New("boom")}), "/readyz")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz down = %d", rec.Code)
	}
}

func TestReadyzWarnsButStaysReady(t *testing.T) {
	t.Parallel()
	h := NewHandlerWithWarnings(fakePinger{}, func() []string { return []string{"root CA key on the server"} })
	rec := get(h, "/readyz")
	if rec.Code != http.StatusOK {
		t.Fatalf("a warning must not fail readiness: %d", rec.Code)
	}
	if got := rec.Body.String(); !strings.Contains(got, "warning: root CA key on the server") {
		t.Errorf("body = %q", got)
	}
	clean := get(NewHandlerWithWarnings(fakePinger{}, func() []string { return nil }), "/readyz")
	if clean.Body.String() != "ready" {
		t.Errorf("clean body = %q", clean.Body.String())
	}
}
