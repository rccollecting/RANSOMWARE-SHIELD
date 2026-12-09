package postgres

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// tenantTx implementa ports.TenantTx sobre una transacción con app.tenant_id
// ya fijado. Todas las consultas son parametrizadas; RLS hace el filtro por
// tenant y además cada INSERT pone tenant_id explícito (WITH CHECK).
type tenantTx struct {
	tx       pgx.Tx
	tenantID string
}

var _ ports.TenantTx = (*tenantTx)(nil)

func (t *tenantTx) Savepoint(ctx context.Context, fn func(ctx context.Context) error) error {
	sp, err := t.tx.Begin(ctx)
	if err != nil {
		return err
	}
	if err := fn(ctx); err != nil {
		_ = sp.Rollback(ctx)
		return err
	}
	return sp.Commit(ctx)
}

// ---------- tenants ----------

const tenantCols = "id, name, is_platform, mode, auto_response_enabled, envelope_seq, created_at"

func scanTenant(r pgx.Row) (domain.Tenant, error) {
	var tn domain.Tenant
	var mode string
	err := r.Scan(&tn.ID, &tn.Name, &tn.IsPlatform, &mode, &tn.AutoResponseEnabled, &tn.EnvelopeSeq, &tn.CreatedAt)
	tn.Mode = shieldv1.Mode(mode)
	return tn, mapErr(err)
}

func (t *tenantTx) CreateTenant(ctx context.Context, tn domain.Tenant) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO tenants (id, name, is_platform, mode, auto_response_enabled, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, tn.ID, tn.Name, tn.IsPlatform, string(tn.Mode), tn.AutoResponseEnabled, tn.CreatedAt)
	return mapErr(err)
}

func (t *tenantTx) GetTenant(ctx context.Context) (domain.Tenant, error) {
	return scanTenant(t.tx.QueryRow(ctx, "SELECT "+tenantCols+" FROM tenants WHERE id = $1", t.tenantID))
}

func (t *tenantTx) LockTenant(ctx context.Context) (domain.Tenant, error) {
	return scanTenant(t.tx.QueryRow(ctx, "SELECT "+tenantCols+" FROM tenants WHERE id = $1 FOR UPDATE", t.tenantID))
}

func (t *tenantTx) SetEnvelopeSeq(ctx context.Context, seq int64) error {
	_, err := t.tx.Exec(ctx, "UPDATE tenants SET envelope_seq = $2 WHERE id = $1 AND envelope_seq < $2", t.tenantID, seq)
	return mapErr(err)
}

func (t *tenantTx) SetTenantMode(ctx context.Context, mode string, auto bool) error {
	_, err := t.tx.Exec(ctx, "UPDATE tenants SET mode = $2, auto_response_enabled = $3 WHERE id = $1", t.tenantID, mode, auto)
	return mapErr(err)
}

// ---------- usuarios ----------

const userCols = `u.id, u.tenant_id, t.name, u.email, u.password_hash, u.role, u.totp_secret_enc, u.totp_pending_enc,
	u.totp_last_step, u.disabled, u.failed_logins, u.locked_until, u.created_at, u.last_login_at`

func scanUser(r pgx.Row) (domain.User, error) {
	var u domain.User
	var role string
	var sec, pend *string
	err := r.Scan(&u.ID, &u.TenantID, &u.TenantName, &u.Email, &u.PasswordHash, &role, &sec, &pend,
		&u.TOTPLastStep, &u.Disabled, &u.FailedLogins, &u.LockedUntil, &u.CreatedAt, &u.LastLoginAt)
	u.Role = domain.Role(role)
	u.TOTPSecretEnc = derefStr(sec)
	u.TOTPPendingEnc = derefStr(pend)
	return u, mapErr(err)
}

func (t *tenantTx) CreateUser(ctx context.Context, u domain.User) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO users (id, tenant_id, email, password_hash, role, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, u.ID, t.tenantID, u.Email, u.PasswordHash, string(u.Role), u.CreatedAt)
	return mapErr(err)
}

func (t *tenantTx) GetUser(ctx context.Context, id string) (domain.User, error) {
	return scanUser(t.tx.QueryRow(ctx, "SELECT "+userCols+" FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1", id))
}

func (t *tenantTx) ListUsers(ctx context.Context) ([]domain.User, error) {
	rows, err := t.tx.Query(ctx, "SELECT "+userCols+" FROM users u JOIN tenants t ON t.id = u.tenant_id ORDER BY u.created_at, u.email")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (t *tenantTx) UpdateUserRoleDisabled(ctx context.Context, id string, role domain.Role, disabled bool) error {
	tag, err := t.tx.Exec(ctx, "UPDATE users SET role = $2, disabled = $3 WHERE id = $1", id, string(role), disabled)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (t *tenantTx) CountActiveOwners(ctx context.Context) (int, error) {
	var n int
	err := t.tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE role = 'owner' AND NOT disabled").Scan(&n)
	return n, err
}

func (t *tenantTx) RecordLoginFailure(ctx context.Context, id string, now time.Time, maxFailures int, lockFor time.Duration) (bool, error) {
	until := now.Add(lockFor).UTC().Truncate(time.Microsecond)
	var locked bool
	err := t.tx.QueryRow(ctx, `UPDATE users SET
			failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0 ELSE failed_logins + 1 END,
			locked_until  = CASE WHEN failed_logins + 1 >= $2 THEN $3::timestamptz ELSE locked_until END
		WHERE id = $1
		RETURNING locked_until IS NOT DISTINCT FROM $3::timestamptz`, id, maxFailures, until).Scan(&locked)
	return locked, mapErr(err)
}

func (t *tenantTx) RecordLoginSuccess(ctx context.Context, id string, now time.Time) error {
	_, err := t.tx.Exec(ctx, "UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = $2 WHERE id = $1", id, now)
	return mapErr(err)
}

func (t *tenantTx) SetTOTPPending(ctx context.Context, id, sealed string) error {
	_, err := t.tx.Exec(ctx, "UPDATE users SET totp_pending_enc = $2 WHERE id = $1", id, sealed)
	return mapErr(err)
}

func (t *tenantTx) ConfirmTOTP(ctx context.Context, id, sealed string, step int64) error {
	_, err := t.tx.Exec(ctx, `UPDATE users SET totp_secret_enc = $2, totp_pending_enc = NULL, totp_last_step = $3
		WHERE id = $1 AND totp_secret_enc IS NULL`, id, sealed, step)
	return mapErr(err)
}

func (t *tenantTx) SetTOTPLastStep(ctx context.Context, id string, step int64) error {
	tag, err := t.tx.Exec(ctx, "UPDATE users SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2", id, step)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		// otra solicitud concurrente ya usó ese paso: anti-reuso
		return &domain.Error{Code: domain.CodeTOTPInvalid, Message: "código TOTP ya usado: esperá el siguiente"}
	}
	return nil
}

func (t *tenantTx) ResetTOTP(ctx context.Context, id string) error {
	tag, err := t.tx.Exec(ctx, "UPDATE users SET totp_secret_enc = NULL, totp_pending_enc = NULL WHERE id = $1", id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (t *tenantTx) Unlock(ctx context.Context, id string) error {
	tag, err := t.tx.Exec(ctx, "UPDATE users SET locked_until = NULL, failed_logins = 0 WHERE id = $1", id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// ---------- sesiones ----------

func (t *tenantTx) CreateSession(ctx context.Context, s domain.Session) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO sessions (id, tenant_id, user_id, token_hash, kind, created_at, expires_at, last_seen_at, ip, user_agent)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $6, $8, $9)`,
		s.ID, t.tenantID, s.UserID, s.TokenHash, string(s.Kind), s.CreatedAt, s.ExpiresAt, s.IP, s.UserAgent)
	return mapErr(err)
}

func (t *tenantTx) GetSession(ctx context.Context, id string) (domain.Session, error) {
	var s domain.Session
	var kind string
	err := t.tx.QueryRow(ctx, `SELECT id, tenant_id, user_id, token_hash, kind, created_at, expires_at, last_seen_at, ip, user_agent
		FROM sessions WHERE id = $1`, id).Scan(&s.ID, &s.TenantID, &s.UserID, &s.TokenHash, &kind, &s.CreatedAt, &s.ExpiresAt, &s.LastSeenAt, &s.IP, &s.UserAgent)
	s.Kind = domain.SessionKind(kind)
	return s, mapErr(err)
}

func (t *tenantTx) TouchSession(ctx context.Context, id string, now time.Time) error {
	_, err := t.tx.Exec(ctx, "UPDATE sessions SET last_seen_at = $2 WHERE id = $1", id, now)
	return mapErr(err)
}

func (t *tenantTx) DeleteSession(ctx context.Context, id string) error {
	_, err := t.tx.Exec(ctx, "DELETE FROM sessions WHERE id = $1", id)
	return mapErr(err)
}

func (t *tenantTx) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := t.tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", userID)
	return mapErr(err)
}

func (t *tenantTx) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	tag, err := t.tx.Exec(ctx, "DELETE FROM sessions WHERE expires_at < $1", now)
	return tag.RowsAffected(), mapErr(err)
}

// ---------- tokens de enrolamiento ----------

func (t *tenantTx) CreateEnrollmentToken(ctx context.Context, e domain.EnrollmentToken) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO enrollment_tokens (id, tenant_id, token_hash, label, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, e.ID, t.tenantID, e.TokenHash, e.Label, nullStr(e.CreatedBy), e.CreatedAt, e.ExpiresAt)
	return mapErr(err)
}

func (t *tenantTx) ListEnrollmentTokens(ctx context.Context, limit int) ([]domain.EnrollmentToken, error) {
	rows, err := t.tx.Query(ctx, `SELECT id, label, created_by, created_at, expires_at, used_at, used_by_host
		FROM enrollment_tokens ORDER BY created_at DESC, id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.EnrollmentToken, error) {
		var e domain.EnrollmentToken
		var by, host *string
		err := r.Scan(&e.ID, &e.Label, &by, &e.CreatedAt, &e.ExpiresAt, &e.UsedAt, &host)
		e.TenantID = t.tenantID
		e.CreatedBy = derefStr(by)
		e.UsedByHost = derefStr(host)
		return e, err
	})
}

// ConsumeEnrollmentToken marca el token como usado de forma atómica: solo una
// transacción concurrente ve used_at nulo; la otra queda en 0 filas.
func (t *tenantTx) ConsumeEnrollmentToken(ctx context.Context, id string, now time.Time) (bool, error) {
	tag, err := t.tx.Exec(ctx, `UPDATE enrollment_tokens SET used_at = $2
		WHERE id = $1 AND used_at IS NULL AND expires_at > $2`, id, now)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}

func (t *tenantTx) SetTokenHost(ctx context.Context, id, hostID string) error {
	_, err := t.tx.Exec(ctx, "UPDATE enrollment_tokens SET used_by_host = $2 WHERE id = $1", id, hostID)
	return mapErr(err)
}

func (t *tenantTx) DeleteExpiredTokens(ctx context.Context, now time.Time) (int64, error) {
	tag, err := t.tx.Exec(ctx, "DELETE FROM enrollment_tokens WHERE used_at IS NULL AND expires_at < $1", now)
	return tag.RowsAffected(), mapErr(err)
}

// ---------- claves de firma ----------

func (t *tenantTx) InsertTenantKey(ctx context.Context, k domain.TenantKey) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO tenant_keys (tenant_id, kid, public_key, private_key_enc, active, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`, t.tenantID, k.KID, k.PublicKey, k.PrivateKeyEnc, k.Active, k.CreatedAt)
	return mapErr(err)
}

func scanKey(r pgx.Row) (domain.TenantKey, error) {
	var k domain.TenantKey
	err := r.Scan(&k.TenantID, &k.KID, &k.PublicKey, &k.PrivateKeyEnc, &k.Active, &k.CreatedAt)
	return k, mapErr(err)
}

func (t *tenantTx) ActiveTenantKey(ctx context.Context) (domain.TenantKey, error) {
	return scanKey(t.tx.QueryRow(ctx, `SELECT tenant_id, kid, public_key, private_key_enc, active, created_at
		FROM tenant_keys WHERE active ORDER BY created_at DESC, kid DESC LIMIT 1`))
}

func (t *tenantTx) TenantKeys(ctx context.Context) ([]domain.TenantKey, error) {
	rows, err := t.tx.Query(ctx, `SELECT tenant_id, kid, public_key, private_key_enc, active, created_at
		FROM tenant_keys WHERE active ORDER BY created_at, kid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.TenantKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// ---------- política ----------

func (t *tenantTx) LatestPolicy(ctx context.Context) (domain.PolicyRecord, error) {
	var p domain.PolicyRecord
	var body, env, red []byte
	var by *string
	err := t.tx.QueryRow(ctx, `SELECT tenant_id, version, seq, body, envelope, reductions, created_by, created_at
		FROM policies ORDER BY version DESC LIMIT 1`).Scan(&p.TenantID, &p.Version, &p.Seq, &body, &env, &red, &by, &p.CreatedAt)
	if err != nil {
		return p, mapErr(err)
	}
	p.CreatedBy = derefStr(by)
	if err := json.Unmarshal(body, &p.Body); err != nil {
		return p, err
	}
	if err := json.Unmarshal(env, &p.Envelope); err != nil {
		return p, err
	}
	_ = json.Unmarshal(red, &p.Reductions)
	return p, nil
}

func (t *tenantTx) InsertPolicy(ctx context.Context, p domain.PolicyRecord) error {
	body, err := json.Marshal(p.Body)
	if err != nil {
		return err
	}
	env, err := json.Marshal(p.Envelope)
	if err != nil {
		return err
	}
	red := p.Reductions
	if red == nil {
		red = []domain.Reduction{}
	}
	redJSON, err := json.Marshal(red)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec(ctx, `INSERT INTO policies (tenant_id, version, seq, body, envelope, reductions, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, t.tenantID, p.Version, p.Seq, body, env, redJSON, nullStr(p.CreatedBy), p.CreatedAt)
	return mapErr(err)
}

func (t *tenantTx) CountHostsApplied(ctx context.Context, version int64) (int, int, error) {
	var total, applied int
	err := t.tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE policy_version_applied >= $1)
		FROM hosts WHERE revoked_at IS NULL`, version).Scan(&total, &applied)
	return total, applied, err
}

// ---------- allowlist ----------

func (t *tenantTx) ListAllowlist(ctx context.Context) ([]domain.AllowlistRecord, error) {
	rows, err := t.tx.Query(ctx, `SELECT id, kind, sha256, signer, path_prefix, host_id, reason, expires_at, created_by, created_at
		FROM allowlist_entries ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.AllowlistRecord, error) {
		var e domain.AllowlistRecord
		var kind string
		var sha, signer, path, host, by *string
		err := r.Scan(&e.ID, &kind, &sha, &signer, &path, &host, &e.Reason, &e.ExpiresAt, &by, &e.CreatedAt)
		e.Kind = shieldv1.AllowlistKind(kind)
		e.SHA256, e.Signer, e.PathPrefix, e.HostID, e.CreatedBy = derefStr(sha), derefStr(signer), derefStr(path), derefStr(host), derefStr(by)
		e.TenantID = t.tenantID
		return e, err
	})
}

func (t *tenantTx) InsertAllowlist(ctx context.Context, e domain.AllowlistRecord) error {
	_, err := t.tx.Exec(ctx, `INSERT INTO allowlist_entries (id, tenant_id, kind, sha256, signer, path_prefix, host_id, reason, expires_at, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		e.ID, t.tenantID, string(e.Kind), nullStr(e.SHA256), nullStr(e.Signer), nullStr(e.PathPrefix), nullStr(e.HostID),
		e.Reason, e.ExpiresAt, nullStr(e.CreatedBy), e.CreatedAt)
	return mapErr(err)
}

func (t *tenantTx) DeleteAllowlist(ctx context.Context, id string) (bool, error) {
	tag, err := t.tx.Exec(ctx, "DELETE FROM allowlist_entries WHERE id = $1", id)
	if err != nil {
		return false, mapErr(err)
	}
	return tag.RowsAffected() == 1, nil
}
