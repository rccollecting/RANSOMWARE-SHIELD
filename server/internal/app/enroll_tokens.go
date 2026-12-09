package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"ransomware-shield/server/internal/domain"
)

// Enrollment token limits (design 9.4, CISO 2026-12-09).
const (
	EnrollTokenTTL = 72 * time.Hour
	maxTokenBatch  = 100
)

// TokenStore persists enrollment tokens (only their hashes).
type TokenStore interface {
	CreateEnrollmentTokens(ctx context.Context, p domain.Principal, hashes [][]byte, expires time.Time, sourceIP string) error
}

// Enrollment serves the token console endpoint and the agent enroll endpoint.
type Enrollment struct {
	Auth   *Auth
	Tokens TokenStore
	Now    func() time.Time

	Enroll *AgentEnroller // nil leaves POST /api/v1/agent/enroll unregistered
}

// Routes registers the enrollment endpoints on mux.
func (e *Enrollment) Routes(mux *http.ServeMux) {
	create := e.Auth.Authenticate(e.Auth.Require(domain.ActionEnrollHosts)(http.HandlerFunc(e.createTokens)))
	mux.Handle("POST /api/v1/enrollment-tokens", create)
	if e.Enroll != nil {
		mux.HandleFunc("POST /api/v1/agent/enroll", e.Enroll.handle)
	}
}

// decodeJSON reads a bounded JSON body and returns the error to the caller.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(dst)
}

func (e *Enrollment) createTokens(w http.ResponseWriter, r *http.Request) {
	in := struct {
		Count int `json:"count"`
	}{Count: 1}
	if err := decodeJSON(w, r, &in); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if in.Count < 1 || in.Count > maxTokenBatch {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	tokens, hashes := make([]string, in.Count), make([][]byte, in.Count)
	for i := range tokens {
		tokens[i] = randomToken() // 256 bits
		hashes[i] = hashToken(tokens[i])
	}
	expires := e.Now().Add(EnrollTokenTTL).UTC()
	p, _ := PrincipalFrom(r.Context())
	if err := e.Tokens.CreateEnrollmentTokens(r.Context(), p, hashes, expires, e.Auth.clientIP(r)); err != nil {
		slog.Error("create enrollment tokens", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if in.Count == 1 {
		writeJSON(w, http.StatusCreated, map[string]any{"token": tokens[0], "expires_at": expires})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.WriteHeader(http.StatusCreated)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"token", "expires_at"})
	for _, t := range tokens {
		_ = cw.Write([]string{t, expires.Format(time.RFC3339)})
	}
	cw.Flush()
}
