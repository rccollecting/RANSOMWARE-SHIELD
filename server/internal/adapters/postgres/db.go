// Package postgres implementa ports.Store sobre PostgreSQL con RLS forzada.
// Regla de oro: app.tenant_id se fija con set_config(..., true) SIEMPRE
// dentro de una transacción explícita (WithTenant), nunca a nivel sesión, para
// que una conexión reciclada del pool no arrastre otro tenant.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// AppRole es el rol de la aplicación: DML, sin BYPASSRLS.
const AppRole = "shield_app"

// ConnParams describe una conexión. Password nunca se loguea.
type ConnParams struct {
	Host     string
	Port     int
	Database string
	User     string
	Password string
	SSLMode  string
}

// DSN arma la URL de conexión escapando usuario y contraseña.
func (c ConnParams) DSN() string {
	q := url.Values{}
	if c.SSLMode != "" {
		q.Set("sslmode", c.SSLMode)
	}
	q.Set("application_name", "shieldd")
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(c.User, c.Password),
		Host:     net.JoinHostPort(c.Host, strconv.Itoa(c.Port)),
		Path:     "/" + c.Database,
		RawQuery: q.Encode(),
	}
	return u.String()
}

// String describe la conexión SIN la contraseña (para logs).
func (c ConnParams) String() string {
	return fmt.Sprintf("%s@%s:%d/%s (sslmode=%s)", c.User, c.Host, c.Port, c.Database, c.SSLMode)
}

// DB es el pool de la aplicación (rol shield_app).
type DB struct {
	pool *pgxpool.Pool
}

var _ ports.Store = (*DB)(nil)

// Open abre el pool y verifica la conexión.
func Open(ctx context.Context, dsn string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("configuración de base inválida")
	}
	cfg.MaxConns = 20
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.ConnConfig.ConnectTimeout = 10 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("no se pudo crear el pool: %w", err)
	}
	return &DB{pool: pool}, nil
}

// Close cierra el pool.
func (db *DB) Close() { db.pool.Close() }

// Pool expone el pool (tests de integración).
func (db *DB) Pool() *pgxpool.Pool { return db.pool }

// Ping verifica que la base responda.
func (db *DB) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return db.pool.Ping(ctx)
}

// WithTenantTx corre fn en una transacción con app.tenant_id fijado de forma
// LOCAL a la transacción. Es el helper base de todo acceso a datos de tenant.
func (db *DB) WithTenantTx(ctx context.Context, tenantID string, fn func(tx pgx.Tx) error) error {
	if !domain.IsUUID(tenantID) {
		return errors.New("tenant_id inválido")
	}
	return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", domain.NormalizeID(tenantID)); err != nil {
			return err
		}
		return fn(tx)
	})
}

// WithTenant implementa ports.Store.
func (db *DB) WithTenant(ctx context.Context, tenantID string, fn func(ctx context.Context, tx ports.TenantTx) error) error {
	return db.WithTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return fn(ctx, &tenantTx{tx: tx, tenantID: domain.NormalizeID(tenantID)})
	})
}

// --- búsquedas previas al tenant (SECURITY DEFINER, solo ids) ---

// LookupUserByEmail devuelve tenant y usuario de un email.
func (db *DB) LookupUserByEmail(ctx context.Context, email string) (string, string, error) {
	var t, u string
	err := db.pool.QueryRow(ctx, "SELECT tenant_id, user_id FROM shield_lookup_user_by_email($1)", email).Scan(&t, &u)
	return t, u, mapErr(err)
}

// LookupSession devuelve tenant y sesión del hash de la cookie.
func (db *DB) LookupSession(ctx context.Context, hash []byte) (string, string, error) {
	var t, s string
	err := db.pool.QueryRow(ctx, "SELECT tenant_id, session_id FROM shield_lookup_session($1)", hash).Scan(&t, &s)
	return t, s, mapErr(err)
}

// LookupEnrollmentToken devuelve tenant y token del hash.
func (db *DB) LookupEnrollmentToken(ctx context.Context, hash []byte) (string, string, error) {
	var t, id string
	err := db.pool.QueryRow(ctx, "SELECT tenant_id, token_id FROM shield_lookup_enrollment_token($1)", hash).Scan(&t, &id)
	return t, id, mapErr(err)
}

// TenantIDs lista los ids de todos los tenants.
func (db *DB) TenantIDs(ctx context.Context) ([]string, error) {
	rows, err := db.pool.Query(ctx, "SELECT tenant_id FROM shield_tenant_ids()")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// PlatformTenantID devuelve el id del tenant de plataforma.
func (db *DB) PlatformTenantID(ctx context.Context) (string, error) {
	var id *string
	if err := db.pool.QueryRow(ctx, "SELECT shield_platform_tenant_id()").Scan(&id); err != nil {
		return "", err
	}
	if id == nil {
		return "", domain.ErrNotFound
	}
	return *id, nil
}

// SilentHosts devuelve los hosts sin heartbeat desde cutoff (aún sin alertar).
func (db *DB) SilentHosts(ctx context.Context, cutoff time.Time) ([]domain.TenantRef, error) {
	rows, err := db.pool.Query(ctx, "SELECT tenant_id, host_id FROM shield_silent_hosts($1)", cutoff)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.TenantRef, error) {
		var ref domain.TenantRef
		err := r.Scan(&ref.TenantID, &ref.ID)
		return ref, err
	})
}

// EnsurePartitions crea las particiones del mes de from y los monthsAhead siguientes.
func (db *DB) EnsurePartitions(ctx context.Context, from time.Time, monthsAhead int) (int, error) {
	var n int
	err := db.pool.QueryRow(ctx, "SELECT shield_ensure_partitions($1, $2)", from, monthsAhead).Scan(&n)
	return n, err
}

// DropPartitionsBefore borra las particiones que terminan antes de cutoff.
func (db *DB) DropPartitionsBefore(ctx context.Context, cutoff time.Time) (int, error) {
	var n int
	err := db.pool.QueryRow(ctx, "SELECT shield_drop_partitions_before($1)", cutoff).Scan(&n)
	return n, err
}

// --- errores ---

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrNotFound
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch {
		case pg.Code == "23505":
			return &domain.Error{Code: domain.CodeConflict, Message: "ya existe un registro con esos datos"}
		case pg.Code == "23503":
			return &domain.Error{Code: domain.CodeValidation, Message: "referencia a un registro inexistente"}
		case pg.Code == "42501":
			// RLS (WITH CHECK) o permiso: nunca revela datos de otro tenant.
			return &domain.Error{Code: domain.CodeForbidden, Message: "operación no permitida"}
		case len(pg.Code) == 5 && (pg.Code[:2] == "22" || pg.Code[:2] == "23"):
			return &domain.Error{Code: domain.CodeValidation, Message: "datos fuera de rango o con formato inválido"}
		}
	}
	return err
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
