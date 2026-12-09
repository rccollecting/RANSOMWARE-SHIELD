package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"ransomware-shield/server/internal/domain"
)

// ErrReauth means the TOTP step-up failed (missing, wrong or already used code).
var ErrReauth = errors.New("re-authentication failed")

// checkTOTP verifies a code against the sealed secret and consumes its step,
// so the same code can never be used twice (login or step-up).
func (a *Auth) checkTOTP(ctx context.Context, p domain.Principal, sealed []byte, lastStep int64, code string) bool {
	secret, err := Open(a.MasterKey, sealed)
	if err != nil {
		slog.Error("open totp secret", "err", err)
		return false
	}
	step, ok := VerifyTOTP(string(secret), code, a.Now())
	if !ok || step <= lastStep {
		return false
	}
	used, err := a.Store.ConsumeTOTPStep(ctx, p, step)
	if err != nil {
		slog.Error("consume totp step", "err", err)
		return false
	}
	return used
}

// RequireRecentTOTP is the step-up for sensitive actions (disable user, four
// eyes, kill switch, release): the caller proves possession of the
// authenticator again, with a code that has not been used before. A bad code
// counts toward the account lock like a bad login.
func (a *Auth) RequireRecentTOTP(ctx context.Context, p domain.Principal, code, ip string) error {
	sealed, last, err := a.Store.TOTPState(ctx, p)
	if err != nil || len(sealed) == 0 || code == "" {
		return ErrReauth
	}
	if !a.checkTOTP(ctx, p, sealed, last, code) {
		a.registerFailure(ctx, p, ip)
		return ErrReauth
	}
	return nil
}

func (a *Auth) totpEnroll(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	s, _ := r.Context().Value(sessionKey{}).(domain.Session)
	secret, err := NewTOTPSecret()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sealed, err := Seal(a.MasterKey, []byte(secret))
	if err != nil {
		slog.Error("seal totp secret", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	switch err := a.Store.BeginTOTPEnrollment(r.Context(), p, sealed); {
	case errors.Is(err, domain.ErrAlreadyEnrolled):
		http.Error(w, "totp already enrolled", http.StatusConflict)
	case err != nil:
		slog.Error("begin totp enrollment", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		writeJSON(w, http.StatusOK, map[string]string{"secret": secret, "uri": TOTPURI(a.Issuer, s.Email, secret)})
	}
}

func (a *Auth) totpConfirm(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	var in struct{ Code string }
	if !decode(w, r, &in) {
		return
	}
	sealed, err := a.Store.PendingTOTP(r.Context(), p)
	if err != nil {
		http.Error(w, "no enrollment in progress", http.StatusConflict)
		return
	}
	secret, err := Open(a.MasterKey, sealed)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	step, ok := VerifyTOTP(string(secret), in.Code, a.Now())
	if !ok {
		a.registerFailure(r.Context(), p, a.clientIP(r))
		http.Error(w, "invalid code", http.StatusUnauthorized)
		return
	}
	if err := a.Store.CompleteTOTPEnrollment(r.Context(), p, step, a.clientIP(r)); err != nil {
		slog.Error("complete totp enrollment", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
