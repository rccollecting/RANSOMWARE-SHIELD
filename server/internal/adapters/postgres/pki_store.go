package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// PKIName es la fila de la CA emisora de agentes en la tabla pki.
const PKIName = "agents"

// PKIRecord es la CA emisora guardada (clave cifrada con la master key).
type PKIRecord struct {
	RootCertPEM    string
	IssuingCertPEM string
	IssuingKeyEnc  string
}

// LoadPKI lee la CA emisora (rol shield_app: solo SELECT).
func (db *DB) LoadPKI(ctx context.Context) (PKIRecord, error) {
	var r PKIRecord
	err := db.pool.QueryRow(ctx, "SELECT root_cert_pem, issuing_cert_pem, issuing_key_enc FROM pki WHERE name = $1", PKIName).
		Scan(&r.RootCertPEM, &r.IssuingCertPEM, &r.IssuingKeyEnc)
	return r, mapErr(err)
}

// PKIExists informa si ya hay una CA emisora (conexión del dueño).
func PKIExists(ctx context.Context, p ConnParams) (bool, error) {
	conn, err := pgx.Connect(ctx, p.DSN())
	if err != nil {
		return false, fmt.Errorf("no se pudo conectar como %s: %w", p.String(), err)
	}
	defer conn.Close(context.Background())
	var exists bool
	err = conn.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pki WHERE name = $1)", PKIName).Scan(&exists)
	return exists, err
}

// SavePKI guarda (o reemplaza con force) la CA emisora. Corre como el dueño:
// shield_app no puede escribir la tabla pki.
func SavePKI(ctx context.Context, p ConnParams, r PKIRecord, force bool) error {
	conn, err := pgx.Connect(ctx, p.DSN())
	if err != nil {
		return fmt.Errorf("no se pudo conectar como %s: %w", p.String(), err)
	}
	defer conn.Close(context.Background())
	if force {
		_, err = conn.Exec(ctx, `INSERT INTO pki (name, root_cert_pem, issuing_cert_pem, issuing_key_enc) VALUES ($1, $2, $3, $4)
			ON CONFLICT (name) DO UPDATE SET root_cert_pem = EXCLUDED.root_cert_pem,
				issuing_cert_pem = EXCLUDED.issuing_cert_pem, issuing_key_enc = EXCLUDED.issuing_key_enc, created_at = now()`,
			PKIName, r.RootCertPEM, r.IssuingCertPEM, r.IssuingKeyEnc)
	} else {
		_, err = conn.Exec(ctx, `INSERT INTO pki (name, root_cert_pem, issuing_cert_pem, issuing_key_enc) VALUES ($1, $2, $3, $4)`,
			PKIName, r.RootCertPEM, r.IssuingCertPEM, r.IssuingKeyEnc)
	}
	if e, ok := domain.AsError(mapErr(err)); ok && e.Code == domain.CodeConflict {
		return fmt.Errorf("la PKI ya está inicializada: usá --force para reemplazarla (invalida los certificados de TODOS los agentes)")
	}
	return err
}
