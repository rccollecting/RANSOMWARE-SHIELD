package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/rccollecting/ransomware-shield/server/migrations"
)

// MigrateOptions configura `shieldd migrate`.
type MigrateOptions struct {
	Owner       ConnParams // rol dueño (migra, dueño de las tablas)
	AppPassword string     // contraseña de shield_app (desde SHIELD_DB_APP_PASSWORD_FILE)
	Logger      *slog.Logger
	Now         time.Time
}

// PartitionPlan devuelve desde cuándo y cuántos meses asegurar: cubre la
// ventana de retención (90 días hacia atrás) y 3 meses hacia adelante.
func PartitionPlan(now time.Time) (from time.Time, months int) {
	return now.Add(-92 * 24 * time.Hour), 7
}

// Migrate crea o actualiza el rol shield_app, aplica las migraciones con
// goose como el rol dueño, aplica los GRANT y crea las particiones.
func Migrate(ctx context.Context, o MigrateOptions) error {
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	if o.Now.IsZero() {
		o.Now = time.Now().UTC()
	}
	if err := ValidateAppPassword(o.AppPassword); err != nil {
		return err
	}
	conn, err := connectOrCreateDB(ctx, o.Owner, log)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())

	var super, bypass, createRole bool
	if err := conn.QueryRow(ctx, "SELECT rolsuper, rolbypassrls, rolcreaterole FROM pg_roles WHERE rolname = current_user").
		Scan(&super, &bypass, &createRole); err != nil {
		return fmt.Errorf("no se pudieron leer los atributos del rol dueño: %w", err)
	}
	if !super && !bypass {
		return fmt.Errorf("el rol dueño %q necesita BYPASSRLS para las funciones SECURITY DEFINER de búsqueda previa al tenant: "+
			"ejecutá como superusuario `ALTER ROLE %s BYPASSRLS;`", o.Owner.User, o.Owner.User)
	}
	if !super && !createRole {
		return fmt.Errorf("el rol dueño %q necesita CREATEROLE para crear %s: ejecutá como superusuario `ALTER ROLE %s CREATEROLE;`",
			o.Owner.User, AppRole, o.Owner.User)
	}

	if err := ensureAppRole(ctx, conn, o.AppPassword); err != nil {
		return err
	}
	log.Info("rol de la aplicación listo", "rol", AppRole)

	db := stdlib.OpenDB(*conn.Config())
	defer db.Close()
	if err := runGoose(ctx, db, log); err != nil {
		return err
	}
	if err := applyGrants(ctx, conn, o.Owner.Database); err != nil {
		return fmt.Errorf("no se pudieron aplicar los GRANT: %w", err)
	}
	from, months := PartitionPlan(o.Now)
	var created int
	if err := conn.QueryRow(ctx, "SELECT shield_ensure_partitions($1, $2)", from, months).Scan(&created); err != nil {
		return fmt.Errorf("no se pudieron crear las particiones: %w", err)
	}
	log.Info("migraciones aplicadas", "particiones_nuevas", created)
	return nil
}

func connectOrCreateDB(ctx context.Context, p ConnParams, log *slog.Logger) (*pgx.Conn, error) {
	conn, err := pgx.Connect(ctx, p.DSN())
	if err == nil {
		return conn, nil
	}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "3D000" {
		return nil, fmt.Errorf("no se pudo conectar como %s: %w", p.String(), err)
	}
	// La base no existe: se crea conectando a "postgres" (requiere CREATEDB).
	admin := p
	admin.Database = "postgres"
	ac, err := pgx.Connect(ctx, admin.DSN())
	if err != nil {
		return nil, fmt.Errorf("la base %q no existe y no se pudo conectar a \"postgres\" para crearla: %w", p.Database, err)
	}
	defer ac.Close(context.Background())
	if _, err := ac.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{p.Database}.Sanitize()+" ENCODING 'UTF8'"); err != nil {
		return nil, fmt.Errorf("no se pudo crear la base %q (el rol dueño necesita CREATEDB): %w", p.Database, err)
	}
	log.Info("base creada", "base", p.Database)
	return pgx.Connect(ctx, p.DSN())
}

var scramRe = regexp.MustCompile(`^SCRAM-SHA-256\$[0-9]+:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$`)

// ensureAppRole crea o actualiza shield_app. La contraseña viaja como
// verificador SCRAM calculado acá: el texto plano nunca llega al servidor ni
// a sus logs de sentencias.
func ensureAppRole(ctx context.Context, conn *pgx.Conn, password string) error {
	verifier, err := SCRAMVerifier(password)
	if err != nil {
		return err
	}
	if !scramRe.MatchString(verifier) {
		return errors.New("verificador SCRAM con formato inesperado")
	}
	var exists bool
	if err := conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", AppRole).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		stmt := "CREATE ROLE " + AppRole + " LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '" + verifier + "'"
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("no se pudo crear el rol %s: %w", AppRole, err)
		}
		return nil
	}
	// Desde PostgreSQL 16, un rol no superusuario solo puede nombrar en ALTER
	// ROLE los atributos que él mismo tiene (REPLICATION, SUPERUSER...): se
	// actualiza la contraseña y después se corrigen solo los atributos de más.
	if _, err := conn.Exec(ctx, "ALTER ROLE "+AppRole+" LOGIN PASSWORD '"+verifier+"'"); err != nil {
		return fmt.Errorf("no se pudo actualizar el rol %s: %w", AppRole, err)
	}
	var super, repl, bypass, createDB, createRole bool
	if err := conn.QueryRow(ctx, `SELECT rolsuper, rolreplication, rolbypassrls, rolcreatedb, rolcreaterole
		FROM pg_roles WHERE rolname = $1`, AppRole).Scan(&super, &repl, &bypass, &createDB, &createRole); err != nil {
		return err
	}
	fix := []struct {
		on   bool
		attr string
	}{{super, "NOSUPERUSER"}, {repl, "NOREPLICATION"}, {bypass, "NOBYPASSRLS"}, {createDB, "NOCREATEDB"}, {createRole, "NOCREATEROLE"}}
	for _, f := range fix {
		if !f.on {
			continue
		}
		if _, err := conn.Exec(ctx, "ALTER ROLE "+AppRole+" "+f.attr); err != nil {
			return fmt.Errorf("el rol %s tiene un atributo peligroso que hay que quitar como superusuario: ALTER ROLE %s %s; (%w)",
				AppRole, AppRole, f.attr, err)
		}
	}
	return nil
}

func runGoose(ctx context.Context, db *sql.DB, log *slog.Logger) error {
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithDisableGlobalRegistry(true))
	if err != nil {
		return fmt.Errorf("goose: %w", err)
	}
	res, err := p.Up(ctx)
	if err != nil {
		return fmt.Errorf("falló una migración: %w", err)
	}
	for _, r := range res {
		if r.Source != nil {
			log.Info("migración aplicada", "version", r.Source.Version, "archivo", r.Source.Path)
		}
	}
	return nil
}

// applyGrants da a shield_app solo DML, con excepciones: audit_log sin
// UPDATE/DELETE (append-only), policies sin UPDATE/DELETE (versiones
// inmutables), pki solo lectura y sin acceso a la tabla de goose.
func applyGrants(ctx context.Context, conn *pgx.Conn, database string) error {
	dbIdent := pgx.Identifier{database}.Sanitize()
	stmts := []string{
		"REVOKE ALL ON DATABASE " + dbIdent + " FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + dbIdent + " TO " + AppRole,
		"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
		"GRANT USAGE ON SCHEMA public TO " + AppRole,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + AppRole,
		"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO " + AppRole,
		"REVOKE ALL ON TABLE goose_db_version FROM " + AppRole,
		"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE pki FROM " + AppRole,
		"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_log FROM " + AppRole,
		"REVOKE UPDATE, DELETE, TRUNCATE ON TABLE policies FROM " + AppRole,
		"REVOKE TRUNCATE ON ALL TABLES IN SCHEMA public FROM " + AppRole,
	}
	for _, s := range stmts {
		if _, err := conn.Exec(ctx, s); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	// Funciones: nadie por defecto; shield_app solo las shield_*.
	rows, err := conn.Query(ctx, `SELECT p.oid::regprocedure::text, p.proname
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = 'public'`)
	if err != nil {
		return err
	}
	type fn struct{ sig, name string }
	var fns []fn
	for rows.Next() {
		var f fn
		if err := rows.Scan(&f.sig, &f.name); err != nil {
			rows.Close()
			return err
		}
		fns = append(fns, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, f := range fns {
		if _, err := conn.Exec(ctx, "REVOKE ALL ON FUNCTION "+f.sig+" FROM PUBLIC"); err != nil {
			return err
		}
		if len(f.name) > 7 && f.name[:7] == "shield_" {
			if _, err := conn.Exec(ctx, "GRANT EXECUTE ON FUNCTION "+f.sig+" TO "+AppRole); err != nil {
				return err
			}
		}
	}
	return nil
}
