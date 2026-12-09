//go:build integration

// Package integration corre contra un PostgreSQL real. Uso:
//
//	SHIELD_TEST_DB_URL=postgres://shield_owner:<pw>@127.0.0.1:55433/postgres?sslmode=disable \
//	  go test -tags=integration ./internal/integration/
//
// El rol de la URL tiene que poder crear bases y roles y tener BYPASSRLS (el
// mismo perfil que el rol dueño de producción). Cada corrida crea una base
// descartable y la borra al final.
package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rccollecting/ransomware-shield/server/internal/adapters/postgres"
)

var (
	ownerParams postgres.ConnParams
	appDB       *postgres.DB
	quiet       = slog.New(slog.NewTextHandler(io.Discard, nil))
)

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func TestMain(m *testing.M) {
	raw := os.Getenv("SHIELD_TEST_DB_URL")
	if raw == "" {
		fmt.Println("SHIELD_TEST_DB_URL no está definida: se saltean los tests de integración")
		os.Exit(0)
	}
	u, err := url.Parse(raw)
	if err != nil {
		fmt.Println("SHIELD_TEST_DB_URL inválida")
		os.Exit(2)
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = 5432
	}
	pw, _ := u.User.Password()
	ownerParams = postgres.ConnParams{Host: u.Hostname(), Port: port, User: u.User.Username(), Password: pw,
		Database: "shield_it_" + randHex(4), SSLMode: u.Query().Get("sslmode")}
	appPW := randHex(16)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	if err := postgres.Migrate(ctx, postgres.MigrateOptions{Owner: ownerParams, AppPassword: appPW, Logger: quiet}); err != nil {
		cancel()
		fmt.Println("migrate:", err)
		os.Exit(1)
	}
	// La segunda corrida tiene que ser idempotente.
	if err := postgres.Migrate(ctx, postgres.MigrateOptions{Owner: ownerParams, AppPassword: appPW, Logger: quiet}); err != nil {
		cancel()
		fmt.Println("migrate (2da vez):", err)
		os.Exit(1)
	}
	app := ownerParams
	app.User, app.Password = postgres.AppRole, appPW
	appDB, err = postgres.Open(ctx, app.DSN())
	cancel()
	if err != nil {
		fmt.Println("open:", err)
		os.Exit(1)
	}
	code := m.Run()
	appDB.Close()
	dropDB()
	os.Exit(code)
}

func dropDB() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin := ownerParams
	admin.Database = "postgres"
	c, err := pgx.Connect(ctx, admin.DSN())
	if err != nil {
		fmt.Println("no se pudo borrar la base de prueba:", err)
		return
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, "DROP DATABASE IF EXISTS "+pgx.Identifier{ownerParams.Database}.Sanitize()+" WITH (FORCE)"); err != nil {
		fmt.Println("no se pudo borrar la base de prueba:", err)
	}
}

func ownerConn(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), ownerParams.DSN())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}
