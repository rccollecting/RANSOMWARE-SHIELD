package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// Parámetros de autenticación (design §7, §18.4).
const (
	MaxFailedLogins = 5
	LockDuration    = 15 * time.Minute
	PreAuthTTL      = 5 * time.Minute
	SessionTTL      = 12 * time.Hour
	SessionIdle     = 60 * time.Minute
	sessionTouchGap = time.Minute
	maxPasswordLen  = 1024
	MinPasswordLen  = 12
)

// Próximo paso del login.
const (
	NextTOTP       = "totp"
	NextTOTPEnroll = "totp_enroll"
)

var errBadCredentials = &domain.Error{Code: domain.CodeUnauthorized, Message: "email o contraseña incorrectos"}

// LoginResult es el resultado del primer paso.
type LoginResult struct {
	Next      string
	PreToken  string
	ExpiresAt time.Time
}

// SessionResult es una sesión completa recién creada.
type SessionResult struct {
	Token     string
	ExpiresAt time.Time
	Actor     Actor
	User      domain.User
}

// NormalizeEmail pasa a minúsculas y recorta.
func NormalizeEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// ValidEmail hace una validación mínima de forma.
func ValidEmail(e string) bool {
	if len(e) < 3 || len(e) > 320 || strings.ContainsAny(e, " \t\r\n<>\"") {
		return false
	}
	at := strings.IndexByte(e, '@')
	return at > 0 && at == strings.LastIndexByte(e, '@') && at < len(e)-1
}

// Login es el primer paso: contraseña. Fija la pre-autenticación (5 min).
func (s *Services) Login(ctx context.Context, email, password, ip, userAgent string) (LoginResult, error) {
	if !s.LoginLimiter.Allow(ip) {
		return LoginResult{}, &domain.Error{Code: domain.CodeRateLimited, Message: "demasiados intentos: esperá un minuto"}
	}
	email = NormalizeEmail(email)
	if email == "" || len(email) > 320 || password == "" || len(password) > maxPasswordLen {
		s.Hasher.DummyVerify(password)
		return LoginResult{}, errBadCredentials
	}
	tenantID, userID, err := s.Store.LookupUserByEmail(ctx, email)
	if domain.IsNotFound(err) {
		s.Hasher.DummyVerify(password)
		s.auditPlatform(ctx, "anon", "login_failed", "", ip, map[string]string{"email": truncate(email, 320), "reason": "usuario inexistente"})
		return LoginResult{}, errBadCredentials
	}
	if err != nil {
		return LoginResult{}, err
	}
	now := s.now()
	var res LoginResult
	var outErr error
	err = s.Store.WithTenant(ctx, tenantID, func(ctx context.Context, tx ports.TenantTx) error {
		u, err := tx.GetUser(ctx, userID)
		if err != nil {
			return err
		}
		actor := &Actor{UserID: u.ID, TenantID: u.TenantID, Email: u.Email, Role: u.Role, IP: ip}
		if u.IsLocked(now) {
			s.Hasher.DummyVerify(password)
			outErr = lockedError(u)
			return s.audit(ctx, tx, actor, "login_rejected_locked", u.ID, nil)
		}
		ok, verr := s.Hasher.Verify(u.PasswordHash, password)
		if verr != nil || !ok || u.Disabled {
			outErr = errBadCredentials
			reason := "contraseña incorrecta"
			if u.Disabled && ok {
				reason = "usuario desactivado"
			}
			return s.recordFailure(ctx, tx, actor, u, now, "login_failed", reason)
		}
		// La contraseña correcta NO resetea el contador: solo el login
		// completo (con TOTP) lo hace. Si no, se podría probar TOTP sin fin.
		token, hash := randomToken("")
		sess := domain.Session{ID: domain.NewID(), UserID: u.ID, TokenHash: hash, Kind: domain.SessionPreAuth,
			CreatedAt: now, ExpiresAt: now.Add(PreAuthTTL), IP: ip, UserAgent: truncate(userAgent, 512)}
		if err := tx.CreateSession(ctx, sess); err != nil {
			return err
		}
		res = LoginResult{Next: NextTOTP, PreToken: token, ExpiresAt: sess.ExpiresAt}
		if !u.TOTPEnrolled() {
			res.Next = NextTOTPEnroll
		}
		return s.audit(ctx, tx, actor, "login_password_ok", u.ID, map[string]string{"next": res.Next})
	})
	if err != nil {
		return LoginResult{}, err
	}
	if outErr != nil {
		return LoginResult{}, outErr
	}
	return res, nil
}

func lockedError(u domain.User) error {
	msg := "cuenta bloqueada temporalmente por intentos fallidos"
	if u.LockedUntil != nil {
		msg += " hasta " + u.LockedUntil.UTC().Format(time.RFC3339)
	}
	return &domain.Error{Code: domain.CodeLocked, Message: msg + "; otro owner puede desbloquearla"}
}

// recordFailure suma un fallo (contraseña o TOTP), bloquea al quinto y audita.
func (s *Services) recordFailure(ctx context.Context, tx ports.TenantTx, actor *Actor, u domain.User, now time.Time, action, reason string) error {
	locked, err := tx.RecordLoginFailure(ctx, u.ID, now, MaxFailedLogins, LockDuration)
	if err != nil {
		return err
	}
	if err := s.audit(ctx, tx, actor, action, u.ID, map[string]string{"reason": reason}); err != nil {
		return err
	}
	if locked {
		s.Log.Warn("cuenta bloqueada por intentos fallidos", "usuario", u.ID, "tenant", u.TenantID)
		return s.audit(ctx, tx, actor, "user_locked", u.ID, map[string]any{"minutes": int(LockDuration.Minutes())})
	}
	return nil
}

// preAuth carga la sesión de pre-autenticación y su usuario.
func (s *Services) preAuth(ctx context.Context, tx ports.TenantTx, sessionID string, now time.Time) (domain.Session, domain.User, error) {
	sess, err := tx.GetSession(ctx, sessionID)
	if err != nil {
		return sess, domain.User{}, domain.ErrUnauthorized
	}
	if sess.Kind != domain.SessionPreAuth || !now.Before(sess.ExpiresAt) {
		return sess, domain.User{}, &domain.Error{Code: domain.CodeUnauthorized, Message: "la pre-autenticación venció: volvé a ingresar la contraseña"}
	}
	u, err := tx.GetUser(ctx, sess.UserID)
	if err != nil || u.Disabled {
		return sess, u, domain.ErrUnauthorized
	}
	if u.IsLocked(now) {
		return sess, u, lockedError(u)
	}
	return sess, u, nil
}

func (s *Services) lookupSession(ctx context.Context, token string) (tenantID, sessionID string, err error) {
	if token == "" || len(token) > 256 {
		return "", "", domain.ErrUnauthorized
	}
	t, id, err := s.Store.LookupSession(ctx, HashToken(token))
	if domain.IsNotFound(err) {
		return "", "", domain.ErrUnauthorized
	}
	return t, id, err
}

// VerifyLoginTOTP es el segundo paso: valida el TOTP y crea la sesión.
func (s *Services) VerifyLoginTOTP(ctx context.Context, preToken, code, ip, userAgent string) (SessionResult, error) {
	if !s.LoginLimiter.Allow(ip) {
		return SessionResult{}, &domain.Error{Code: domain.CodeRateLimited, Message: "demasiados intentos: esperá un minuto"}
	}
	tenantID, sid, err := s.lookupSession(ctx, preToken)
	if err != nil {
		return SessionResult{}, err
	}
	now := s.now()
	var res SessionResult
	var outErr error
	err = s.Store.WithTenant(ctx, tenantID, func(ctx context.Context, tx ports.TenantTx) error {
		sess, u, err := s.preAuth(ctx, tx, sid, now)
		if err != nil {
			return err
		}
		actor := &Actor{UserID: u.ID, TenantID: u.TenantID, Email: u.Email, Role: u.Role, IP: ip}
		if !u.TOTPEnrolled() {
			outErr = &domain.Error{Code: domain.CodeTOTPRequired, Message: "primero tenés que enrolar TOTP"}
			return nil
		}
		secret, err := s.Sealer.Open(u.TOTPSecretEnc, "totp:"+u.ID)
		if err != nil {
			return err
		}
		step, ok := domain.VerifyTOTP(string(secret), code, now, u.TOTPLastStep)
		if !ok {
			outErr = &domain.Error{Code: domain.CodeTOTPInvalid, Message: "código TOTP incorrecto o ya usado"}
			return s.recordFailure(ctx, tx, actor, u, now, "login_totp_failed", "TOTP incorrecto")
		}
		if err := tx.SetTOTPLastStep(ctx, u.ID, step); err != nil {
			return err
		}
		res, err = s.finishLogin(ctx, tx, sess, u, actor, now, userAgent)
		return err
	})
	if err != nil {
		return SessionResult{}, err
	}
	if outErr != nil {
		return SessionResult{}, outErr
	}
	return res, nil
}

func (s *Services) finishLogin(ctx context.Context, tx ports.TenantTx, pre domain.Session, u domain.User, actor *Actor, now time.Time, userAgent string) (SessionResult, error) {
	if err := tx.RecordLoginSuccess(ctx, u.ID, now); err != nil {
		return SessionResult{}, err
	}
	if err := tx.DeleteSession(ctx, pre.ID); err != nil {
		return SessionResult{}, err
	}
	token, hash := randomToken("")
	sess := domain.Session{ID: domain.NewID(), UserID: u.ID, TokenHash: hash, Kind: domain.SessionFull,
		CreatedAt: now, ExpiresAt: now.Add(SessionTTL), IP: actor.IP, UserAgent: truncate(userAgent, 512)}
	if err := tx.CreateSession(ctx, sess); err != nil {
		return SessionResult{}, err
	}
	tn, err := tx.GetTenant(ctx)
	if err != nil {
		return SessionResult{}, err
	}
	if err := s.audit(ctx, tx, actor, "login", u.ID, nil); err != nil {
		return SessionResult{}, err
	}
	u.LastLoginAt = &now
	u.TenantName = tn.Name
	a := Actor{UserID: u.ID, TenantID: u.TenantID, TenantName: tn.Name, PlatformTenant: tn.IsPlatform, Email: u.Email,
		Role: u.Role, IP: actor.IP, SessionID: sess.ID}
	return SessionResult{Token: token, ExpiresAt: sess.ExpiresAt, Actor: a, User: u}, nil
}

// TOTPEnrollment es el secreto propuesto para enrolar.
type TOTPEnrollment struct {
	Secret     string
	OTPAuthURL string
}

// StartTOTPEnroll genera un secreto nuevo para un usuario sin TOTP.
func (s *Services) StartTOTPEnroll(ctx context.Context, preToken string) (TOTPEnrollment, error) {
	tenantID, sid, err := s.lookupSession(ctx, preToken)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	now := s.now()
	var out TOTPEnrollment
	err = s.Store.WithTenant(ctx, tenantID, func(ctx context.Context, tx ports.TenantTx) error {
		_, u, err := s.preAuth(ctx, tx, sid, now)
		if err != nil {
			return err
		}
		if u.TOTPEnrolled() {
			return &domain.Error{Code: domain.CodeConflict, Message: "el usuario ya tiene TOTP: ingresá el código"}
		}
		secret := domain.NewTOTPSecret()
		sealed, err := s.Sealer.Seal([]byte(secret), "totp:"+u.ID)
		if err != nil {
			return err
		}
		if err := tx.SetTOTPPending(ctx, u.ID, sealed); err != nil {
			return err
		}
		out = TOTPEnrollment{Secret: secret, OTPAuthURL: domain.TOTPURL(secret, u.Email)}
		return nil
	})
	return out, err
}

// ConfirmTOTPEnroll valida el primer código, guarda el secreto y crea la sesión.
func (s *Services) ConfirmTOTPEnroll(ctx context.Context, preToken, code, ip, userAgent string) (SessionResult, error) {
	if !s.LoginLimiter.Allow(ip) {
		return SessionResult{}, &domain.Error{Code: domain.CodeRateLimited, Message: "demasiados intentos: esperá un minuto"}
	}
	tenantID, sid, err := s.lookupSession(ctx, preToken)
	if err != nil {
		return SessionResult{}, err
	}
	now := s.now()
	var res SessionResult
	var outErr error
	err = s.Store.WithTenant(ctx, tenantID, func(ctx context.Context, tx ports.TenantTx) error {
		sess, u, err := s.preAuth(ctx, tx, sid, now)
		if err != nil {
			return err
		}
		actor := &Actor{UserID: u.ID, TenantID: u.TenantID, Email: u.Email, Role: u.Role, IP: ip}
		if u.TOTPEnrolled() {
			outErr = &domain.Error{Code: domain.CodeConflict, Message: "el usuario ya tiene TOTP"}
			return nil
		}
		if u.TOTPPendingEnc == "" {
			outErr = &domain.Error{Code: domain.CodeValidation, Message: "primero pedí el secreto con GET /auth/totp/enroll"}
			return nil
		}
		secret, err := s.Sealer.Open(u.TOTPPendingEnc, "totp:"+u.ID)
		if err != nil {
			return err
		}
		step, ok := domain.VerifyTOTP(string(secret), code, now, u.TOTPLastStep)
		if !ok {
			outErr = &domain.Error{Code: domain.CodeTOTPInvalid, Message: "código TOTP incorrecto"}
			return s.recordFailure(ctx, tx, actor, u, now, "totp_enroll_failed", "TOTP incorrecto")
		}
		if err := tx.ConfirmTOTP(ctx, u.ID, u.TOTPPendingEnc, step); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, actor, "totp_enrolled", u.ID, nil); err != nil {
			return err
		}
		u.TOTPSecretEnc, u.TOTPPendingEnc, u.TOTPLastStep = u.TOTPPendingEnc, "", step
		res, err = s.finishLogin(ctx, tx, sess, u, actor, now, userAgent)
		return err
	})
	if err != nil {
		return SessionResult{}, err
	}
	if outErr != nil {
		return SessionResult{}, outErr
	}
	return res, nil
}

// Authenticate valida la cookie de sesión y devuelve el actor. Un usuario
// desactivado queda afuera en la solicitud siguiente.
func (s *Services) Authenticate(ctx context.Context, token, ip string) (Actor, domain.User, error) {
	tenantID, sid, err := s.lookupSession(ctx, token)
	if err != nil {
		return Actor{}, domain.User{}, err
	}
	now := s.now()
	var a Actor
	var user domain.User
	var outErr error
	err = s.Store.WithTenant(ctx, tenantID, func(ctx context.Context, tx ports.TenantTx) error {
		sess, err := tx.GetSession(ctx, sid)
		if err != nil {
			outErr = domain.ErrUnauthorized
			return nil
		}
		if sess.Kind != domain.SessionFull || !now.Before(sess.ExpiresAt) || now.Sub(sess.LastSeenAt) > SessionIdle {
			outErr = &domain.Error{Code: domain.CodeUnauthorized, Message: "la sesión venció"}
			return tx.DeleteSession(ctx, sess.ID)
		}
		u, err := tx.GetUser(ctx, sess.UserID)
		if err != nil || u.Disabled || !u.TOTPEnrolled() {
			outErr = domain.ErrUnauthorized
			return tx.DeleteSession(ctx, sess.ID)
		}
		tn, err := tx.GetTenant(ctx)
		if err != nil {
			return err
		}
		if now.Sub(sess.LastSeenAt) > sessionTouchGap {
			if err := tx.TouchSession(ctx, sess.ID, now); err != nil {
				return err
			}
		}
		u.TenantName = tn.Name
		user = u
		a = Actor{UserID: u.ID, TenantID: u.TenantID, TenantName: tn.Name, PlatformTenant: tn.IsPlatform,
			Email: u.Email, Role: u.Role, IP: ip, SessionID: sess.ID}
		return nil
	})
	if err != nil {
		return Actor{}, domain.User{}, err
	}
	if outErr != nil {
		return Actor{}, domain.User{}, outErr
	}
	return a, user, nil
}

// Logout cierra la sesión.
func (s *Services) Logout(ctx context.Context, a Actor) error {
	return s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		if err := tx.DeleteSession(ctx, a.SessionID); err != nil {
			return err
		}
		return s.audit(ctx, tx, &a, "logout", a.UserID, nil)
	})
}

// CSRFToken deriva el token CSRF de la cookie de sesión (no se guarda).
func CSRFToken(sessionToken string) string {
	m := hmac.New(sha256.New, []byte(sessionToken))
	m.Write([]byte("shield-csrf-v1"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// CheckCSRF compara en tiempo constante.
func CheckCSRF(sessionToken, header string) bool {
	if sessionToken == "" || header == "" {
		return false
	}
	return hmac.Equal([]byte(CSRFToken(sessionToken)), []byte(header))
}

// withStepUp corre fn en la transacción del tenant del actor solo si el
// código TOTP de re-autenticación es válido (anti-reuso incluido). Si el
// código es incorrecto, el fallo se registra (cuenta para el bloqueo) en una
// transacción aparte, porque la de la acción se deshace.
func (s *Services) withStepUp(ctx context.Context, a Actor, code string, fn func(ctx context.Context, tx ports.TenantTx) error) error {
	now := s.now()
	var stepErr *domain.Error
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		u, err := tx.GetUser(ctx, a.UserID)
		if err != nil {
			return domain.ErrUnauthorized
		}
		if u.IsLocked(now) {
			return lockedError(u)
		}
		if strings.TrimSpace(code) == "" {
			return &domain.Error{Code: domain.CodeTOTPRequired, Message: "esta acción exige re-autenticación: mandá el código TOTP en X-TOTP-Code"}
		}
		secret, err := s.Sealer.Open(u.TOTPSecretEnc, "totp:"+u.ID)
		if err != nil {
			return err
		}
		step, ok := domain.VerifyTOTP(string(secret), code, now, u.TOTPLastStep)
		if !ok {
			stepErr = &domain.Error{Code: domain.CodeTOTPInvalid, Message: "código TOTP incorrecto o ya usado: esperá el siguiente"}
			return stepErr
		}
		if err := tx.SetTOTPLastStep(ctx, u.ID, step); err != nil {
			return err
		}
		return fn(ctx, tx)
	})
	if stepErr != nil {
		ferr := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
			u, err := tx.GetUser(ctx, a.UserID)
			if err != nil {
				return err
			}
			return s.recordFailure(ctx, tx, &a, u, now, "reauth_totp_failed", "TOTP de re-autenticación incorrecto")
		})
		if ferr != nil {
			s.Log.Error("no se pudo registrar el fallo de re-autenticación", "err", ferr)
		}
	}
	return err
}
