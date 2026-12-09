package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/mail"
	"sync"
	"time"

	"ransomware-shield/server/internal/domain"
)

// SessionCookie uses the __Host- prefix: browsers only accept it with Secure,
// Path=/ and no Domain, so it cannot be set from a sibling subdomain.
const SessionCookie = "__Host-session"

const (
	csrfHeader     = "X-CSRF-Token"
	minPasswordLen = 12
	maxBodyBytes   = 1 << 16
)

// Store is what the auth service needs from persistence.
type Store interface {
	LookupLogin(ctx context.Context, email string) (domain.Account, error)
	CreateSession(ctx context.Context, a domain.Account, tokenHash []byte, csrf string, expires time.Time, totpPending bool) error
	// LookupSession returns domain.ErrNotFound for unknown, expired or revoked
	// sessions and for sessions of disabled users.
	LookupSession(ctx context.Context, tokenHash []byte, now time.Time) (domain.Session, error)
	RevokeSession(ctx context.Context, p domain.Principal) error
	CreateUser(ctx context.Context, p domain.Principal, email, passwordHash string, role domain.Role, sourceIP string) (string, error)
}

// Auth serves login, logout and user creation, and guards other routes.
type Auth struct {
	Store Store
	Now   func() time.Time
	TTL   time.Duration
}

type principalKey struct{}

// PrincipalFrom returns the authenticated caller set by Authenticate.
func PrincipalFrom(ctx context.Context) (domain.Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(domain.Principal)
	return p, ok
}

// Routes registers the auth endpoints on mux.
func (a *Auth) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.Handle("POST /api/v1/auth/logout", a.Authenticate(http.HandlerFunc(a.logout)))
	mux.Handle("POST /api/v1/users", a.Authenticate(a.Require(domain.ActionManageUsers)(http.HandlerFunc(a.createUser))))
}

// Authenticate requires a valid session cookie and, for state-changing
// methods, the CSRF token of that session.
func (a *Auth) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(SessionCookie)
		if err != nil || c.Value == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		s, err := a.Store.LookupSession(r.Context(), hashToken(c.Value), a.Now())
		if errors.Is(err, domain.ErrNotFound) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err != nil {
			slog.Error("session lookup", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(s.CSRFToken)) != 1 {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		p := domain.Principal{UserID: s.UserID, TenantID: s.TenantID, Role: s.Role, SessionID: s.ID}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

// Require answers 403 unless the authenticated role may perform action.
func (a *Auth) Require(action domain.Action) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if !domain.Can(p.Role, action) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// dummyPasswordHash is verified for unknown emails so login takes the same
// time whether or not the account exists.
func dummyPasswordHash() string {
	dummyOnce.Do(func() { dummyHash, _ = HashPassword("not-a-real-password") })
	return dummyHash
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Email, Password string }
	if !decode(w, r, &in) {
		return
	}
	acct, err := a.Store.LookupLogin(r.Context(), in.Email)
	hash := acct.PasswordHash
	if err != nil {
		hash = dummyPasswordHash()
	}
	ok := VerifyPassword(hash, in.Password) && err == nil && !acct.Disabled
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		slog.Error("login lookup", "err", err)
	}
	if !ok {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	token, csrf := randomToken(), randomToken()
	expires := a.Now().Add(a.TTL)
	if err := a.Store.CreateSession(r.Context(), acct, hashToken(token), csrf, expires, false); err != nil {
		slog.Error("create session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/", Expires: expires,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": csrf, "role": string(acct.Role)})
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	if err := a.Store.RevokeSession(r.Context(), p); err != nil {
		slog.Error("revoke session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email, Password string
		Role            domain.Role
	}
	if !decode(w, r, &in) {
		return
	}
	// platform_admin is created out of band (shieldd), never through the API.
	if _, err := mail.ParseAddress(in.Email); err != nil || len(in.Password) < minPasswordLen ||
		!in.Role.Valid() || in.Role == domain.RolePlatformAdmin {
		http.Error(w, "invalid user", http.StatusBadRequest)
		return
	}
	hash, err := HashPassword(in.Password)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	p, _ := PrincipalFrom(r.Context())
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	id, err := a.Store.CreateUser(r.Context(), p, in.Email, hash, in.Role, ip)
	if err != nil {
		slog.Error("create user", "err", err)
		http.Error(w, "cannot create user", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err := dec.Decode(dst); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashToken is what the database stores: a leaked table cannot replay sessions.
func hashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}
