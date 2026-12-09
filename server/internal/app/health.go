package app

import (
	"context"
	"net/http"
	"time"
)

// Pinger is the readiness dependency (Postgres).
type Pinger interface {
	Ping(ctx context.Context) error
}

// NewHandler serves /healthz (liveness) and /readyz (readiness).
// Responses never include error details: they could leak connection data.
func NewHandler(db Pinger) http.Handler { return NewHandlerWithWarnings(db, nil) }

// NewHandlerWithWarnings is NewHandler plus findings that warn without failing
// readiness (for example a root CA key left on the server). The warnings are
// fixed operator-facing sentences, never error details.
func NewHandlerWithWarnings(db Pinger, warnings func() []string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.Ping(ctx); err != nil {
			http.Error(w, "database not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready"))
		if warnings != nil {
			for _, msg := range warnings() {
				_, _ = w.Write([]byte("\nwarning: " + msg))
			}
		}
	})
	return mux
}
