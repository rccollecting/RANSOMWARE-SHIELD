package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"ransomware-shield/server/internal/domain"
)

// Failure-lockout policy (design 18.4); app.MaxFailures and app.LockDuration
// document the same numbers for the HTTP layer.
const (
	maxFailures  = 5
	lockDuration = 15 * time.Minute
)

// ActionOwnerChanged is the audit action that carries the owner_changed
// domain event (created, disabled, email_changed) for the E2 notice (2.13c).
const ActionOwnerChanged = "owner_changed"

// AuthStore persists tenants, users and sessions. Every state change is
// audited in the transaction that makes it.
type AuthStore struct {
	DB    *sql.DB
	Audit Auditor
}

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

// scoped runs fn in the data scope of the principal. platform_admin has no
// tenant and gets the platform scope; any other role needs a valid tenant, so
// an empty tenant can never silently widen into the platform scope.
func (s *AuthStore) scoped(ctx context.Context, p domain.Principal, fn func(*Tx) error) error {
	if p.Role == domain.RolePlatformAdmin {
		if p.TenantID != "" {
			return ErrInvalidTenant
		}
		return WithPlatformTx(ctx, s.DB, fn)
	}
	return WithTenantTx(ctx, s.DB, p.TenantID, fn)
}

// CreateTenant registers a tenant (platform_admin only, audited on the platform chain).
func (s *AuthStore) CreateTenant(ctx context.Context, name string) (string, error) {
	var id string
	err := WithPlatformTx(ctx, s.DB, func(tx *Tx) error {
		if err := tx.QueryRowContext(ctx, `INSERT INTO tenants (name) VALUES ($1) RETURNING id::text`, name).Scan(&id); err != nil {
			return err
		}
		return s.Audit.Append(ctx, tx, Entry{Action: "tenant.create", Target: "tenant/" + id, Payload: map[string]any{"name": name}})
	})
	return id, err
}

// CreatePlatformAdmin creates a platform_admin, which has no tenant.
func (s *AuthStore) CreatePlatformAdmin(ctx context.Context, email, passwordHash string) (string, error) {
	var id string
	err := WithPlatformTx(ctx, s.DB, func(tx *Tx) error {
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO users (tenant_id, email, password_hash, role) VALUES (NULL, $1, $2, 'platform_admin') RETURNING id::text`,
			normEmail(email), passwordHash).Scan(&id); err != nil {
			return err
		}
		return s.Audit.Append(ctx, tx, Entry{Action: "platform_admin.create", Target: "user/" + id})
	})
	return id, err
}

// BootstrapOwner creates the first owner of a tenant (shieldd tenant create).
func (s *AuthStore) BootstrapOwner(ctx context.Context, tenant, email, passwordHash string) (string, error) {
	return s.insertUser(ctx, tenant, domain.Principal{TenantID: tenant}, email, passwordHash, domain.RoleOwner, "")
}

// CreateUser adds a user to the tenant of the acting principal.
func (s *AuthStore) CreateUser(ctx context.Context, p domain.Principal, email, passwordHash string, role domain.Role, sourceIP string) (string, error) {
	return s.insertUser(ctx, p.TenantID, p, email, passwordHash, role, sourceIP)
}

func (s *AuthStore) insertUser(ctx context.Context, tenant string, actor domain.Principal, email, hash string, role domain.Role, ip string) (string, error) {
	var id string
	err := WithTenantTx(ctx, s.DB, tenant, func(tx *Tx) error {
		if err := tx.QueryRowContext(ctx,
			`INSERT INTO users (tenant_id, email, password_hash, role) VALUES ($1, $2, $3, $4) RETURNING id::text`,
			tenant, normEmail(email), hash, string(role)).Scan(&id); err != nil {
			return err
		}
		if err := s.Audit.Append(ctx, tx, Entry{
			TenantID: tenant, ActorID: actor.UserID, Action: "user.create", Target: "user/" + id, SourceIP: ip,
			Payload: map[string]any{"role": string(role)},
		}); err != nil {
			return err
		}
		if role != domain.RoleOwner {
			return nil
		}
		return s.ownerChanged(ctx, tx, tenant, actor, id, ip, map[string]any{"change": "created", "email": normEmail(email)})
	})
	return id, err
}

// ownerChanged records the owner_changed event in the same transaction.
func (s *AuthStore) ownerChanged(ctx context.Context, tx *Tx, tenant string, actor domain.Principal, userID, ip string, payload map[string]any) error {
	return s.Audit.Append(ctx, tx, Entry{
		TenantID: tenant, ActorID: actor.UserID, Action: ActionOwnerChanged, Target: "user/" + userID, SourceIP: ip, Payload: payload,
	})
}

// SetUserDisabled deactivates or reactivates a user of the actor's tenant.
// Open sessions of a disabled user stop working on their next request.
func (s *AuthStore) SetUserDisabled(ctx context.Context, actor domain.Principal, userID string, disabled bool, sourceIP string) error {
	action := "user.enable"
	if disabled {
		action = "user.disable"
	}
	return s.scoped(ctx, actor, func(tx *Tx) error {
		var role, email string
		err := tx.QueryRowContext(ctx,
			`UPDATE users SET disabled_at = CASE WHEN $2::boolean THEN now() ELSE NULL END WHERE id = $1 RETURNING role, email`,
			userID, disabled).Scan(&role, &email)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := s.Audit.Append(ctx, tx, Entry{TenantID: actor.TenantID, ActorID: actor.UserID, Action: action, Target: "user/" + userID, SourceIP: sourceIP}); err != nil {
			return err
		}
		if disabled && role == string(domain.RoleOwner) {
			return s.ownerChanged(ctx, tx, actor.TenantID, actor, userID, sourceIP, map[string]any{"change": "disabled", "email": email})
		}
		return nil
	})
}

// SetUserEmail changes a user's email; for an owner it emits owner_changed
// with the previous and the new address.
func (s *AuthStore) SetUserEmail(ctx context.Context, actor domain.Principal, userID, newEmail, sourceIP string) error {
	return s.scoped(ctx, actor, func(tx *Tx) error {
		var role, old string
		err := tx.QueryRowContext(ctx,
			`UPDATE users u SET email = $2 FROM (SELECT id, email, role FROM users WHERE id = $1 FOR UPDATE) o
WHERE u.id = o.id RETURNING o.role, o.email`, userID, normEmail(newEmail)).Scan(&role, &old)
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := s.Audit.Append(ctx, tx, Entry{TenantID: actor.TenantID, ActorID: actor.UserID, Action: "user.email_change", Target: "user/" + userID, SourceIP: sourceIP}); err != nil {
			return err
		}
		if role != string(domain.RoleOwner) {
			return nil
		}
		return s.ownerChanged(ctx, tx, actor.TenantID, actor, userID, sourceIP,
			map[string]any{"change": "email_changed", "old_email": old, "new_email": normEmail(newEmail)})
	})
}

// LookupLogin finds an account by email across tenants (before any tenant
// context exists) through a SECURITY DEFINER function.
func (s *AuthStore) LookupLogin(ctx context.Context, email string) (domain.Account, error) {
	var a domain.Account
	var role string
	var step sql.NullInt64
	var locked sql.NullTime
	err := s.DB.QueryRowContext(ctx, `
SELECT user_id::text, coalesce(tenant_id::text, ''), password_hash, role, disabled, totp_secret_enc, totp_last_step, locked_until
FROM shield_login_lookup($1)`, normEmail(email)).
		Scan(&a.UserID, &a.TenantID, &a.PasswordHash, &role, &a.Disabled, &a.TOTPSecretEnc, &step, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Account{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Account{}, fmt.Errorf("lookup login: %w", err)
	}
	a.Role = domain.Role(role)
	a.TOTPLastStep = step.Int64
	if locked.Valid {
		a.LockedUntil = &locked.Time
	}
	return a, nil
}

// CreateSession stores a session; only the token hash is persisted.
func (s *AuthStore) CreateSession(ctx context.Context, a domain.Account, tokenHash []byte, csrf string, expires time.Time, totpPending bool) error {
	return s.scoped(ctx, a.Principal(), func(tx *Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (tenant_id, user_id, token_hash, csrf_token, expires_at, totp_pending)
VALUES (NULLIF($1, '')::uuid, $2, $3, $4, $5, $6)`,
			a.TenantID, a.UserID, tokenHash, csrf, expires, totpPending)
		return err
	})
}

// LookupSession returns the live session for a token hash, or ErrNotFound if
// it is unknown, expired, revoked or its user is disabled.
func (s *AuthStore) LookupSession(ctx context.Context, tokenHash []byte, now time.Time) (domain.Session, error) {
	var ses domain.Session
	var role string
	err := s.DB.QueryRowContext(ctx,
		`SELECT id::text, user_id::text, coalesce(tenant_id::text, ''), role, csrf_token, expires_at, email, totp_pending
FROM shield_session_lookup($1, $2)`, tokenHash, now).
		Scan(&ses.ID, &ses.UserID, &ses.TenantID, &role, &ses.CSRFToken, &ses.ExpiresAt, &ses.Email, &ses.TOTPPending)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Session{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Session{}, fmt.Errorf("lookup session: %w", err)
	}
	ses.Role = domain.Role(role)
	return ses, nil
}

// RevokeSession revokes a session of the principal's scope (idempotent).
func (s *AuthStore) RevokeSession(ctx context.Context, p domain.Principal) error {
	return s.scoped(ctx, p, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, p.SessionID)
		return err
	})
}

// RegisterFailure counts a failed password or TOTP. The fifth consecutive one
// locks the account for 15 minutes and audits the lock.
func (s *AuthStore) RegisterFailure(ctx context.Context, p domain.Principal, now time.Time, sourceIP string) (locked bool, err error) {
	err = s.scoped(ctx, p, func(tx *Tx) error {
		var failed int
		if err := tx.QueryRowContext(ctx,
			`UPDATE users SET failed_logins = failed_logins + 1 WHERE id = $1 RETURNING failed_logins`, p.UserID).Scan(&failed); err != nil {
			return err
		}
		if failed < maxFailures {
			return nil
		}
		locked = true
		if _, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins = 0, locked_until = $2 WHERE id = $1`, p.UserID, now.Add(lockDuration)); err != nil {
			return err
		}
		return s.Audit.Append(ctx, tx, Entry{TenantID: p.TenantID, ActorID: p.UserID, Action: "account.locked", Target: "user/" + p.UserID,
			SourceIP: sourceIP, Payload: map[string]any{"failures": failed, "minutes": int(lockDuration / time.Minute)}})
	})
	return locked, err
}

// ResetFailures clears the consecutive-failure counter after a good login.
func (s *AuthStore) ResetFailures(ctx context.Context, p domain.Principal) error {
	return s.scoped(ctx, p, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins = 0 WHERE id = $1 AND failed_logins <> 0`, p.UserID)
		return err
	})
}

// Unlock lifts a lock before it expires. The actor must be another owner of
// the same tenant (RLS hides other tenants' users).
func (s *AuthStore) Unlock(ctx context.Context, actor domain.Principal, userID, sourceIP string) error {
	return s.scoped(ctx, actor, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1`, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return domain.ErrNotFound
		}
		return s.Audit.Append(ctx, tx, Entry{TenantID: actor.TenantID, ActorID: actor.UserID, Action: "user.unlock", Target: "user/" + userID, SourceIP: sourceIP})
	})
}

// BeginTOTPEnrollment stores the sealed pending secret of the user.
func (s *AuthStore) BeginTOTPEnrollment(ctx context.Context, p domain.Principal, sealed []byte) error {
	return s.scoped(ctx, p, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET totp_pending_enc = $2 WHERE id = $1 AND totp_secret_enc IS NULL`, p.UserID, sealed)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return domain.ErrAlreadyEnrolled
		}
		return nil
	})
}

// PendingTOTP returns the sealed secret being enrolled (ErrNotFound if none).
func (s *AuthStore) PendingTOTP(ctx context.Context, p domain.Principal) ([]byte, error) {
	var sealed []byte
	err := s.scoped(ctx, p, func(tx *Tx) error {
		return tx.QueryRowContext(ctx, `SELECT totp_pending_enc FROM users WHERE id = $1`, p.UserID).Scan(&sealed)
	})
	if err == nil && sealed == nil {
		err = domain.ErrNotFound
	}
	return sealed, err
}

// CompleteTOTPEnrollment activates the pending secret (the code of `step` was
// just proven), lifts the restriction of the current session and audits it.
func (s *AuthStore) CompleteTOTPEnrollment(ctx context.Context, p domain.Principal, step int64, sourceIP string) error {
	return s.scoped(ctx, p, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET totp_secret_enc = totp_pending_enc, totp_pending_enc = NULL, totp_last_step = $2
WHERE id = $1 AND totp_pending_enc IS NOT NULL AND totp_secret_enc IS NULL`, p.UserID, step)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return domain.ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET totp_pending = false WHERE id = $1`, p.SessionID); err != nil {
			return err
		}
		return s.Audit.Append(ctx, tx, Entry{TenantID: p.TenantID, ActorID: p.UserID, Action: "user.totp_enroll", Target: "user/" + p.UserID, SourceIP: sourceIP})
	})
}

// TOTPState returns the sealed secret and last used step of the user.
func (s *AuthStore) TOTPState(ctx context.Context, p domain.Principal) (sealed []byte, lastStep int64, err error) {
	var step sql.NullInt64
	err = s.scoped(ctx, p, func(tx *Tx) error {
		return tx.QueryRowContext(ctx, `SELECT totp_secret_enc, totp_last_step FROM users WHERE id = $1`, p.UserID).Scan(&sealed, &step)
	})
	return sealed, step.Int64, err
}

// ConsumeTOTPStep atomically records a step as used. It returns false when the
// step is not newer than the last one (a replayed code).
func (s *AuthStore) ConsumeTOTPStep(ctx context.Context, p domain.Principal, step int64) (bool, error) {
	var ok bool
	err := s.scoped(ctx, p, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET totp_last_step = $2 WHERE id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)`, p.UserID, step)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// ResetTOTP clears the TOTP of another user of the tenant and revokes that
// user's sessions; they must enroll again at the next login.
func (s *AuthStore) ResetTOTP(ctx context.Context, actor domain.Principal, userID, sourceIP string) error {
	return s.scoped(ctx, actor, func(tx *Tx) error { return s.resetTOTP(ctx, tx, actor, actor.TenantID, userID, sourceIP, "owner") })
}

// ResetTOTPByPlatform is the out-of-band recovery (`shieldd user reset-totp`)
// for a tenant whose only owner lost the authenticator. It leaves a trace in
// the tenant chain and in the platform chain.
func (s *AuthStore) ResetTOTPByPlatform(ctx context.Context, email string) error {
	acct, err := s.LookupLogin(ctx, email)
	if err != nil {
		return err
	}
	if acct.TenantID == "" {
		return errors.New("platform_admin has no tenant: reset it directly in the database with a second operator")
	}
	if err := WithTenantTx(ctx, s.DB, acct.TenantID, func(tx *Tx) error {
		return s.resetTOTP(ctx, tx, domain.Principal{TenantID: acct.TenantID}, acct.TenantID, acct.UserID, "", "platform_admin")
	}); err != nil {
		return err
	}
	return WithPlatformTx(ctx, s.DB, func(tx *Tx) error {
		return s.Audit.Append(ctx, tx, Entry{Action: "platform.totp_reset", Target: "user/" + acct.UserID, Payload: map[string]any{"tenant": acct.TenantID}})
	})
}

func (s *AuthStore) resetTOTP(ctx context.Context, tx *Tx, actor domain.Principal, tenant, userID, ip, via string) error {
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET totp_secret_enc = NULL, totp_pending_enc = NULL, totp_last_step = NULL WHERE id = $1`, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return domain.ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	return s.Audit.Append(ctx, tx, Entry{TenantID: tenant, ActorID: actor.UserID, Action: "user.totp_reset", Target: "user/" + userID,
		SourceIP: ip, Payload: map[string]any{"via": via}})
}
