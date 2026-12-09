package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// ActionTamperAttempt is the audit action recorded when something tries to
// modify or delete audit_log.
const ActionTamperAttempt = "audit_tamper_attempt"

// Entry is one audit event. An empty TenantID is a platform event (needs
// WithPlatformTx). Payload must be JSON serializable.
type Entry struct {
	TenantID      string
	ActorID       string
	SecondActorID string // four eyes: the approver
	Action        string
	Target        string
	SourceIP      string
	Payload       map[string]any
}

// Auditor appends to and verifies the hash chain. The zero value uses the
// wall clock; tests inject Now.
type Auditor struct{ Now func() time.Time }

// ChainResult is the outcome of VerifyChain. BrokenSeq is the first entry
// whose link, sequence or content does not check out.
type ChainResult struct {
	OK        bool
	Entries   int
	BrokenSeq int64
}

func (a Auditor) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC().Truncate(time.Microsecond) // timestamptz precision
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

func genesisHash() []byte { return make([]byte, sha256.Size) }

// chainHash is sha256 over prev_hash and every field, each length-prefixed so
// field boundaries are unambiguous. payload is the canonical JSON text.
func chainHash(prev []byte, seq int64, createdAt time.Time, e Entry, payload string) []byte {
	h := sha256.New()
	h.Write(prev)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(seq))
	h.Write(n[:])
	binary.BigEndian.PutUint64(n[:], uint64(createdAt.UnixMicro()))
	h.Write(n[:])
	for _, f := range []string{e.TenantID, e.ActorID, e.SecondActorID, e.Action, e.Target, e.SourceIP, payload} {
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write([]byte(f))
	}
	return h.Sum(nil)
}

// canonicalJSON re-encodes JSON with sorted keys and no spaces, keeping
// numbers verbatim, so the text hashed at append time equals the text hashed
// after Postgres normalizes the jsonb.
func canonicalJSON(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("canonical json: %w", err)
	}
	out, err := json.Marshal(v) // map keys are sorted
	if err != nil {
		return "", fmt.Errorf("canonical json: %w", err)
	}
	return string(out), nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// lockChain serializes appenders of one chain until the transaction ends.
func lockChain(ctx context.Context, tx *Tx, tenant string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "audit:"+tenant)
	return err
}

// Append adds an entry to the chain inside the transaction of the action it
// audits, so action and audit commit or roll back together.
func (a Auditor) Append(ctx context.Context, tx *Tx, e Entry) error {
	if e.Action == "" || e.Target == "" {
		return errors.New("audit: action and target are required")
	}
	if err := lockChain(ctx, tx, e.TenantID); err != nil {
		return fmt.Errorf("audit lock: %w", err)
	}
	raw, err := json.Marshal(e.Payload)
	if err != nil {
		return fmt.Errorf("audit payload: %w", err)
	}
	if e.Payload == nil {
		raw = []byte(`{}`)
	}
	payload, err := canonicalJSON(raw)
	if err != nil {
		return err
	}

	seq, prev := int64(1), genesisHash()
	err = tx.QueryRowContext(ctx,
		`SELECT seq, hash FROM audit_log WHERE tenant_id IS NOT DISTINCT FROM $1::uuid ORDER BY seq DESC LIMIT 1`,
		nullable(e.TenantID)).Scan(&seq, &prev)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		seq, prev = 1, genesisHash()
	case err != nil:
		return fmt.Errorf("audit last entry: %w", err)
	default:
		seq++
	}

	at := a.now()
	hash := chainHash(prev, seq, at, e, payload)
	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit_log (tenant_id, seq, actor_id, second_actor_id, action, target, source_ip, payload, prev_hash, hash, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11)`,
		nullable(e.TenantID), seq, nullable(e.ActorID), nullable(e.SecondActorID), e.Action, e.Target,
		nullable(e.SourceIP), payload, prev, hash, at)
	if err != nil {
		return fmt.Errorf("audit insert: %w", err)
	}
	return nil
}

// VerifyChain recomputes the chain of a tenant ("" is the platform chain) and
// reports the first broken entry. Missing middle entries show up as a gap.
func (a Auditor) VerifyChain(ctx context.Context, tx *Tx, tenant string) (ChainResult, error) {
	rows, err := tx.QueryContext(ctx, `
SELECT seq, coalesce(actor_id::text, ''), coalesce(second_actor_id::text, ''), action, target,
       coalesce(source_ip, ''), payload::text, prev_hash, hash, created_at
FROM audit_log WHERE tenant_id IS NOT DISTINCT FROM $1::uuid ORDER BY seq`, nullable(tenant))
	if err != nil {
		return ChainResult{}, fmt.Errorf("audit read: %w", err)
	}
	defer func() { _ = rows.Close() }()

	res := ChainResult{OK: true}
	want, prev := int64(1), genesisHash()
	for rows.Next() {
		e := Entry{TenantID: tenant}
		var seq int64
		var payload string
		var gotPrev, gotHash []byte
		var at time.Time
		if err := rows.Scan(&seq, &e.ActorID, &e.SecondActorID, &e.Action, &e.Target, &e.SourceIP, &payload, &gotPrev, &gotHash, &at); err != nil {
			return ChainResult{}, fmt.Errorf("audit scan: %w", err)
		}
		canon, err := canonicalJSON([]byte(payload))
		if err != nil {
			return ChainResult{}, err
		}
		if seq != want || !bytes.Equal(gotPrev, prev) || !bytes.Equal(gotHash, chainHash(prev, seq, at.UTC(), e, canon)) {
			return ChainResult{OK: false, Entries: res.Entries, BrokenSeq: want}, rows.Err()
		}
		res.Entries++
		want, prev = seq+1, gotHash
	}
	return res, rows.Err()
}

// IsTamperError reports whether err is the database refusing to change
// audit_log (missing privilege or the immutability trigger).
func IsTamperError(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "42501" && strings.Contains(pg.Message, "audit_log")
}

// RecordTamperAttempt audits a rejected modification of audit_log. It runs in
// its own transaction because the one that failed is already aborted.
func (a Auditor) RecordTamperAttempt(ctx context.Context, db *sql.DB, tenant, actor, sourceIP, attempted string) error {
	e := Entry{
		TenantID: tenant, ActorID: actor, Action: ActionTamperAttempt, Target: "audit_log", SourceIP: sourceIP,
		Payload: map[string]any{"attempted": attempted},
	}
	run := func(tx *Tx) error { return a.Append(ctx, tx, e) }
	if tenant == "" {
		return WithPlatformTx(ctx, db, run)
	}
	return WithTenantTx(ctx, db, tenant, run)
}
