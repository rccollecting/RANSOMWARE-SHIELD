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
	"net/http"
	"net/mail"
	"net/netip"
	"sync"
	"time"

	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/keyring"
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
	SetUserDisabled(ctx context.Context, actor domain.Principal, userID string, disabled bool, sourceIP string) error
	Unlock(ctx context.Context, actor domain.Principal, userID, sourceIP string) error
	ResetTOTP(ctx context.Context, actor domain.Principal, userID, sourceIP string) error

	RegisterFailure(ctx context.Context, p domain.Principal, now time.Time, sourceIP string) (locked bool, err error)
	ResetFailures(ctx context.Context, p domain.Principal) error

	BeginTOTPEnrollment(ctx context.Context, p domain.Principal, sealed []byte) error
	PendingTOTP(ctx context.Context, p domain.Principal) ([]byte, error)
	CompleteTOTPEnrollment(ctx context.Context, p domain.Principal, step int64, sourceIP string) error
	TOTPState(ctx context.Context, p domain.Principal) (sealed []byte, lastStep int64, err error)
	ConsumeTOTPStep(ctx context.Context, p domain.Principal, step int64) (bool, error)
}

// Auth serves login, logout and user creation, and guards other routes.
type Auth struct {
	Store          Store
	Now            func() time.Time
	TTL            time.Duration
	MasterKey      []byte         // 32 bytes: seals the TOTP secrets (single-key mode, version 1)
	Keys           *keyring.Ring  // versioned keyring; when set it takes precedence over MasterKey
	IPs            *IPLimiter     // login attempts per IP; nil disables the limit
	Issuer         string         // shown by authenticator apps
	TrustedProxies []netip.Prefix // peers whose X-Forwarded-For is believed (SHIELD_TRUSTED_PROXIES)
}

type (
	principalKey struct{}
	sessionKey   struct{}
)

// PrincipalFrom returns the authenticated caller set by Authenticate.
func PrincipalFrom(ctx context.Context) (domain.Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(domain.Principal)
	return p, ok
}

// Routes registers the auth endpoints on mux.
func (a *Auth) Routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.Handle("POST /api/v1/auth/logout", a.authenticate(http.HandlerFunc(a.logout), true))
	// Enrollment is the only thing a session without TOTP may do.
	mux.Handle("POST /api/v1/auth/totp/enroll", a.authenticate(http.HandlerFunc(a.totpEnroll), true))
	mux.Handle("POST /api/v1/auth/totp/confirm", a.authenticate(http.HandlerFunc(a.totpConfirm), true))

	owner := a.Require(domain.ActionManageUsers)
	mux.Handle("POST /api/v1/users", a.Authenticate(owner(http.HandlerFunc(a.createUser))))
	mux.Handle("POST /api/v1/users/{id}/disable", a.Authenticate(owner(http.HandlerFunc(a.disableUser))))
	mux.Handle("POST /api/v1/users/{id}/unlock", a.Authenticate(owner(http.HandlerFunc(a.unlockUser))))
	mux.Handle("POST /api/v1/users/{id}/reset-totp", a.Authenticate(owner(http.HandlerFunc(a.resetUserTOTP))))
}

// Authenticate requires a valid session cookie of a user with TOTP enrolled
// and, for state-changing methods, the CSRF token of that session.
func (a *Auth) Authenticate(next http.Handler) http.Handler { return a.authenticate(next, false) }

func (a *Auth) authenticate(next http.Handler, allowPending bool) http.Handler {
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
		if s.TOTPPending && !allowPending {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "totp_enrollment_required"})
			return
		}
		p := domain.Principal{UserID: s.UserID, TenantID: s.TenantID, Role: s.Role, SessionID: s.ID}
		ctx := context.WithValue(r.Context(), principalKey{}, p)
		ctx = context.WithValue(ctx, sessionKey{}, s)
		next.ServeHTTP(w, r.WithContext(ctx))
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

// loginFailed answers every credential failure identically.
func loginFailed(w http.ResponseWriter) {
	http.Error(w, "invalid credentials", http.StatusUnauthorized)
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	ip := a.clientIP(r)
	// Over the limit: refuse before reading or evaluating any credential.
	if a.IPs != nil && !a.IPs.Allow(ip) {
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	var in struct {
		Email, Password string
		TOTPCode        string `json:"totp_code"`
	}
	if !decode(w, r, &in) {
		return
	}
	acct, err := a.Store.LookupLogin(r.Context(), in.Email)
	hash := acct.PasswordHash
	if err != nil {
		hash = dummyPasswordHash()
		if !errors.Is(err, domain.ErrNotFound) {
			slog.Error("login lookup", "err", err)
		}
	}
	passwordOK := VerifyPassword(hash, in.Password) && err == nil
	now := a.Now()
	// Locked or disabled accounts get the same answer, and a locked account
	// does not accumulate more failures.
	if !passwordOK && err == nil && !acct.Disabled && !LockedAt(now, acct.LockedUntil) {
		a.registerFailure(r.Context(), acct.Principal(), ip)
	}
	if !passwordOK || acct.Disabled || LockedAt(now, acct.LockedUntil) {
		loginFailed(w)
		return
	}

	enrolled := len(acct.TOTPSecretEnc) > 0
	if enrolled {
		if in.TOTPCode == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "totp_required"})
			return
		}
		if !a.checkTOTP(r.Context(), acct.Principal(), acct.TOTPSecretEnc, acct.TOTPLastStep, in.TOTPCode) {
			a.registerFailure(r.Context(), acct.Principal(), ip)
			loginFailed(w)
			return
		}
	}
	if err := a.Store.ResetFailures(r.Context(), acct.Principal()); err != nil {
		slog.Error("reset failures", "err", err)
	}

	token, csrf := randomToken(), randomToken()
	expires := now.Add(a.TTL)
	if err := a.Store.CreateSession(r.Context(), acct, hashToken(token), csrf, expires, !enrolled); err != nil {
		slog.Error("create session", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/", Expires: expires,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"csrf_token": csrf, "role": string(acct.Role), "totp_enrollment_required": !enrolled})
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
	id, err := a.Store.CreateUser(r.Context(), p, in.Email, hash, in.Role, a.clientIP(r))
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

// registerFailure counts a failed password or TOTP toward the account lock.
func (a *Auth) registerFailure(ctx context.Context, p domain.Principal, ip string) {
	if _, err := a.Store.RegisterFailure(ctx, p, a.Now(), ip); err != nil {
		slog.Error("register failure", "err", err)
	}
}
