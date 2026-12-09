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

// AuthStore persists tenants, users and sessions. Every state change is
// audited in the transaction that makes it.
type AuthStore struct {
	DB    *sql.DB
	Audit Auditor
}

func normEmail(e string) string { return strings.ToLower(strings.TrimSpace(e)) }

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
		return s.Audit.Append(ctx, tx, Entry{
			TenantID: tenant, ActorID: actor.UserID, Action: "user.create", Target: "user/" + id, SourceIP: ip,
			Payload: map[string]any{"role": string(role)},
		})
	})
	return id, err
}

// SetUserDisabled deactivates or reactivates a user of the actor's tenant.
// Open sessions of a disabled user stop working on their next request.
func (s *AuthStore) SetUserDisabled(ctx context.Context, actor domain.Principal, userID string, disabled bool, sourceIP string) error {
	action := "user.enable"
	if disabled {
		action = "user.disable"
	}
	return WithTenantTx(ctx, s.DB, actor.TenantID, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET disabled_at = CASE WHEN $2::boolean THEN now() ELSE NULL END WHERE id = $1`, userID, disabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return domain.ErrNotFound
		}
		return s.Audit.Append(ctx, tx, Entry{TenantID: actor.TenantID, ActorID: actor.UserID, Action: action, Target: "user/" + userID, SourceIP: sourceIP})
	})
}

// LookupLogin finds an account by email across tenants (before any tenant
// context exists) through a SECURITY DEFINER function.
func (s *AuthStore) LookupLogin(ctx context.Context, email string) (domain.Account, error) {
	var a domain.Account
	var role string
	err := s.DB.QueryRowContext(ctx, `SELECT user_id::text, tenant_id::text, password_hash, role, disabled FROM shield_login_lookup($1)`,
		normEmail(email)).Scan(&a.UserID, &a.TenantID, &a.PasswordHash, &role, &a.Disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Account{}, domain.ErrNotFound
	}
	a.Role = domain.Role(role)
	return a, err
}

// CreateSession stores a session; only the token hash is persisted.
func (s *AuthStore) CreateSession(ctx context.Context, a domain.Account, tokenHash []byte, csrf string, expires time.Time) error {
	return WithTenantTx(ctx, s.DB, a.TenantID, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (tenant_id, user_id, token_hash, csrf_token, expires_at) VALUES ($1, $2, $3, $4, $5)`,
			a.TenantID, a.UserID, tokenHash, csrf, expires)
		return err
	})
}

// LookupSession returns the live session for a token hash, or ErrNotFound if
// it is unknown, expired, revoked or its user is disabled.
func (s *AuthStore) LookupSession(ctx context.Context, tokenHash []byte, now time.Time) (domain.Session, error) {
	var ses domain.Session
	var role string
	err := s.DB.QueryRowContext(ctx,
		`SELECT id::text, user_id::text, tenant_id::text, role, csrf_token, expires_at FROM shield_session_lookup($1, $2)`,
		tokenHash, now).Scan(&ses.ID, &ses.UserID, &ses.TenantID, &role, &ses.CSRFToken, &ses.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.Session{}, domain.ErrNotFound
	}
	if err != nil {
		return domain.Session{}, fmt.Errorf("lookup session: %w", err)
	}
	ses.Role = domain.Role(role)
	return ses, nil
}

// RevokeSession revokes a session of the principal's tenant (idempotent).
func (s *AuthStore) RevokeSession(ctx context.Context, p domain.Principal) error {
	return WithTenantTx(ctx, s.DB, p.TenantID, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, p.SessionID)
		return err
	})
}
