package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/keyring"
)

// Audit actions of a master key rotation (platform chain). Payloads carry the
// target version and counters only, never key material.
const (
	ActionRotationStarted   = "master_key_rotation_started"
	ActionRotationCompleted = "master_key_rotation_completed"
	ActionRotationFailed    = "master_key_rotation_failed"
)

const defaultRotationBatch = 100

// Rotator re-encrypts every sealed value under the current version of the
// master key ring (design 18.5): TOTP secrets, tenant signing keys, NATS account seeds and the CA
// key files. It must connect as the owner role, which is the bootstrap
// superuser and therefore reads every tenant (RLS does not apply to it).
//
// A run is resumable and idempotent without extra state: every value carries
// its key version, so what remains is always "values not at the current
// version". Each batch commits on its own; the master_key_rotations row only
// records progress for the operator.
type Rotator struct {
	DB          *sql.DB
	Keys        *keyring.Ring // current key plus the previous one(s) still in use
	SecretsDir  string        // holds issuing.key.enc (and root.key.enc if still there)
	TOTPContext func(userID string) []byte
	Audit       Auditor
	BatchSize   int
}

// RotationResult reports what a run changed.
type RotationResult struct{ Resealed int }

type rotationTarget struct {
	table, keyCol, col string
	reseal             func(id string, sealed []byte) ([]byte, bool, error)
}

func (r Rotator) targets() []rotationTarget {
	totp := func(id string, sealed []byte) ([]byte, bool, error) {
		ctx := r.TOTPContext(id)
		pt, ver, err := r.Keys.Open(ctx, nil, sealed)
		if err != nil {
			return nil, false, err
		}
		if ver == r.Keys.Current() {
			return sealed, false, nil
		}
		out, err := r.Keys.Seal(ctx, pt)
		return out, err == nil, err
	}
	return []rotationTarget{
		{"users", "id", "totp_secret_enc", totp},
		{"users", "id", "totp_pending_enc", totp},
		{"tenant_keys", "tenant_id", "signing_key_enc", func(id string, sealed []byte) ([]byte, bool, error) {
			return pki.Reseal(r.Keys, pki.PurposeTenantSigning, id, sealed)
		}},
		{"tenant_keys", "tenant_id", "nats_account_seed_enc", func(id string, sealed []byte) ([]byte, bool, error) {
			return pki.Reseal(r.Keys, pki.PurposeNATSAccount, id, sealed)
		}},
	}
}

// Run performs the rotation and audits its start and its end.
func (r Rotator) Run(ctx context.Context) (RotationResult, error) {
	to := r.Keys.Current()
	var rotationID int64
	err := WithPlatformTx(ctx, r.DB, func(tx *Tx) error {
		if err := tx.QueryRowContext(ctx, `INSERT INTO master_key_rotations (to_version) VALUES ($1) RETURNING id`, to).Scan(&rotationID); err != nil {
			return err
		}
		return r.Audit.Append(ctx, tx, Entry{Action: ActionRotationStarted, Target: fmt.Sprintf("master_key/v%d", to),
			Payload: map[string]any{"to_version": to, "rotation_id": rotationID}})
	})
	if err != nil {
		return RotationResult{}, fmt.Errorf("start rotation: %w", err)
	}

	total, stage, err := r.reseal(ctx, rotationID)
	if err != nil {
		r.finish(ctx, rotationID, "failed", ActionRotationFailed, total, map[string]any{"stage": stage})
		return RotationResult{Resealed: total}, fmt.Errorf("rotation failed at %s (already re-encrypted values stay valid; fix the cause and run it again): %w", stage, err)
	}
	if err := r.finish(ctx, rotationID, "completed", ActionRotationCompleted, total, nil); err != nil {
		return RotationResult{Resealed: total}, fmt.Errorf("record rotation end: %w", err)
	}
	return RotationResult{Resealed: total}, nil
}

func (r Rotator) reseal(ctx context.Context, rotationID int64) (total int, stage string, err error) {
	for _, t := range r.targets() {
		stage = t.table + "." + t.col
		n, err := r.resealTable(ctx, rotationID, t)
		total += n
		if err != nil {
			return total, stage, err
		}
	}
	for _, f := range []struct {
		name    string
		purpose pki.Purpose
	}{{pki.FileIssuingKey, pki.PurposeIssuingCA}, {pki.FileRootKey, pki.PurposeRootCA}} {
		stage = f.name
		changed, err := r.resealFile(filepath.Join(r.SecretsDir, f.name), f.purpose)
		if err != nil {
			return total, stage, err
		}
		if changed {
			total++
		}
	}
	return total, "", nil
}

// resealTable re-encrypts a column batch by batch, one transaction each.
func (r Rotator) resealTable(ctx context.Context, rotationID int64, t rotationTarget) (int, error) {
	prefix := []byte(fmt.Sprintf("v%d:", r.Keys.Current()))
	size := r.BatchSize
	if size <= 0 {
		size = defaultRotationBatch
	}
	sel := fmt.Sprintf(`SELECT %[2]s::text, %[3]s FROM %[1]s WHERE %[3]s IS NOT NULL
AND substring(%[3]s from 1 for $1) IS DISTINCT FROM $2::bytea ORDER BY %[2]s LIMIT $3 FOR UPDATE`, t.table, t.keyCol, t.col)
	upd := fmt.Sprintf(`UPDATE %s SET %s = $1 WHERE %s = $2::uuid`, t.table, t.col, t.keyCol)

	done := 0
	for {
		n := 0
		err := inTx(ctx, r.DB, `SELECT set_config('app.platform_admin', $1, true)`, "on", func(tx *Tx) error {
			type row struct {
				id     string
				sealed []byte
			}
			var batch []row
			rows, err := tx.QueryContext(ctx, sel, len(prefix), prefix, size)
			if err != nil {
				return err
			}
			for rows.Next() {
				var x row
				if err := rows.Scan(&x.id, &x.sealed); err != nil {
					_ = rows.Close()
					return err
				}
				batch = append(batch, x)
			}
			if err := rows.Close(); err != nil {
				return err
			}
			if err := rows.Err(); err != nil {
				return err
			}
			for _, x := range batch {
				out, changed, err := t.reseal(x.id, x.sealed)
				if err != nil {
					return fmt.Errorf("row %s: %w", x.id, err)
				}
				if !changed {
					return fmt.Errorf("row %s is not at v%d but cannot be re-encrypted", x.id, r.Keys.Current())
				}
				if _, err := tx.ExecContext(ctx, upd, out, x.id); err != nil {
					return err
				}
				n++
			}
			if n == 0 {
				return nil
			}
			_, err = tx.ExecContext(ctx, `UPDATE master_key_rotations SET resealed = resealed + $2 WHERE id = $1`, rotationID, n)
			return err
		})
		if err != nil {
			return done, err
		}
		if n == 0 {
			return done, nil
		}
		done += n
	}
}

// resealFile re-encrypts a sealed CA key file atomically (temp file + rename).
func (r Rotator) resealFile(path string, purpose pki.Purpose) (bool, error) {
	sealed, err := os.ReadFile(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	out, changed, err := pki.Reseal(r.Keys, purpose, "", sealed)
	if err != nil || !changed {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rotate-*")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after a successful rename
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}

// finish records the end of a run. A failure to record the end of a failed
// run is ignored: the original error is the one worth reporting.
func (r Rotator) finish(ctx context.Context, rotationID int64, status, action string, total int, extra map[string]any) error {
	payload := map[string]any{"to_version": r.Keys.Current(), "rotation_id": rotationID, "resealed": total}
	for k, v := range extra {
		payload[k] = v
	}
	return WithPlatformTx(ctx, r.DB, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE master_key_rotations SET status = $2, finished_at = now() WHERE id = $1`, rotationID, status); err != nil {
			return err
		}
		return r.Audit.Append(ctx, tx, Entry{Action: action, Target: fmt.Sprintf("master_key/v%d", r.Keys.Current()), Payload: payload})
	})
}
