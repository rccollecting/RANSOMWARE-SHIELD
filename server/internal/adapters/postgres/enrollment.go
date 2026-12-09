package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"ransomware-shield/server/internal/domain"
)

// ActionEnrollmentTokenCreated and ActionAgentEnrolled are the audit actions
// of this flow. Neither payload ever carries a token, hash or secret.
const (
	ActionEnrollmentTokenCreated = "enrollment_token_created"
	ActionAgentEnrolled          = "agent_enrolled"
)

// EnrollmentStore persists enrollment tokens and the hosts they create.
type EnrollmentStore struct {
	DB    *sql.DB
	Audit Auditor
}

// CreateEnrollmentTokens stores the hashes of new tokens for the principal's tenant.
func (s *EnrollmentStore) CreateEnrollmentTokens(ctx context.Context, p domain.Principal, hashes [][]byte, expires time.Time, sourceIP string) error {
	return WithTenantTx(ctx, s.DB, p.TenantID, func(tx *Tx) error {
		for _, h := range hashes {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO enrollment_tokens (tenant_id, token_hash, expires_at) VALUES ($1, $2, $3)`,
				p.TenantID, h, expires); err != nil {
				return err
			}
		}
		return s.Audit.Append(ctx, tx, Entry{
			TenantID: p.TenantID, ActorID: p.UserID, Action: ActionEnrollmentTokenCreated, Target: "enrollment_tokens", SourceIP: sourceIP,
			Payload: map[string]any{"count": len(hashes), "expires_at": expires.UTC().Format(time.RFC3339)},
		})
	})
}

// Enroll consumes the token and creates the host in one transaction. The
// tenant is the one on the token row. Unknown, used and expired tokens all
// return domain.ErrNotFound. issue runs inside the transaction: if it fails,
// the token is given back. A tenant without keys or policy returns
// domain.ErrTenantNotProvisioned and keeps the token.
func (s *EnrollmentStore) Enroll(ctx context.Context, tokenHash []byte, now time.Time, hostname, sourceIP string,
	issue func(domain.EnrollGrant) (domain.EnrollIssued, error)) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // no-op after Commit

	var tokenID, tenant string
	err = tx.QueryRowContext(ctx, `SELECT token_id::text, tenant_id::text FROM shield_consume_enrollment_token($1, $2)`,
		tokenHash, now).Scan(&tokenID, &tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("consume token: %w", err)
	}
	if !ValidTenantID(tenant) {
		return ErrInvalidTenant
	}
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant); err != nil {
		return fmt.Errorf("set context: %w", err)
	}

	g := domain.EnrollGrant{TenantID: tenant}
	err = tx.QueryRowContext(ctx, `SELECT signing_key_enc, nats_account_jwt, nats_account_seed_enc FROM tenant_keys WHERE tenant_id = $1`, tenant).
		Scan(&g.Keys.SigningKeyEnc, &g.Keys.NATSAccountJWT, &g.Keys.NATSSeedEnc)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrTenantNotProvisioned
	}
	if err != nil {
		return fmt.Errorf("tenant keys: %w", err)
	}
	err = tx.QueryRowContext(ctx, `SELECT version, body::text FROM policies WHERE tenant_id = $1 ORDER BY version DESC LIMIT 1`, tenant).
		Scan(&g.Policy.Version, (*bytesText)(&g.Policy.Body))
	if errors.Is(err, sql.ErrNoRows) {
		return domain.ErrTenantNotProvisioned
	}
	if err != nil {
		return fmt.Errorf("current policy: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO hosts (tenant_id, hostname) VALUES ($1, $2) RETURNING id::text`, tenant, hostname).
		Scan(&g.AgentID); err != nil {
		return fmt.Errorf("create host: %w", err)
	}

	issued, err := issue(g)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET cert_serial = $2, nats_user_pub = $3, breakglass_hash = $4 WHERE id = $1`,
		g.AgentID, issued.CertSerial, issued.NATSUserPub, issued.BreakglassHash); err != nil {
		return fmt.Errorf("record host identity: %w", err)
	}
	if err := s.Audit.Append(ctx, tx, Entry{
		TenantID: tenant, Action: ActionAgentEnrolled, Target: "host/" + g.AgentID, SourceIP: sourceIP,
		Payload: map[string]any{"hostname": hostname, "cert_serial": issued.CertSerial, "token_id": tokenID},
	}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// bytesText scans a text column into a byte slice.
type bytesText []byte

func (b *bytesText) Scan(v any) error {
	switch x := v.(type) {
	case string:
		*b = []byte(x)
	case []byte:
		*b = append((*b)[:0], x...)
	default:
		return fmt.Errorf("cannot scan %T into bytes", v)
	}
	return nil
}
