package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/adapters/pki"
	"github.com/rccollecting/ransomware-shield/server/internal/adapters/postgres"
	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// ---------- migrate ----------

func cmdMigrate(envFile string, args []string, stderr io.Writer) error {
	if len(args) > 0 {
		return fmt.Errorf("migrate no acepta argumentos: %w", errUsage)
	}
	e, err := loadEnv(envFile, stderr, app.NeedDBOwner, app.NeedDBApp)
	if err != nil {
		return err
	}
	defer e.close()
	owner, err := e.dbParams(true)
	if err != nil {
		return err
	}
	appPW, err := app.ReadSecret(e.cfg, "SHIELD_DB_APP_PASSWORD_FILE", e.cfg.DB.AppPasswordFile, e.log)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	e.log.Info("migrando", "db", owner.String())
	return postgres.Migrate(ctx, postgres.MigrateOptions{Owner: owner, AppPassword: string(appPW), Logger: e.log})
}

// ---------- pki init ----------

func cmdPKI(envFile string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "init" {
		return fmt.Errorf("uso: shieldd pki init [--export-root-dir <dir>] [--dev] [--force]: %w", errUsage)
	}
	fs := flag.NewFlagSet("pki init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	exportDir := fs.String("export-root-dir", "", "carpeta donde se exporta la clave de la CA raíz (para guardarla FUERA del servidor)")
	dev := fs.Bool("dev", false, "dev: deja la clave raíz y un certificado TLS de prueba en SHIELD_SECRETS_DIR")
	force := fs.Bool("force", false, "reemplaza una PKI existente (invalida TODOS los certificados de agentes)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	e, err := loadEnv(envFile, stderr, app.NeedDBOwner, app.NeedMasterKey, app.NeedSecretsDir)
	if err != nil {
		return err
	}
	defer e.close()
	if *dev && !e.cfg.IsDev() {
		return errors.New("--dev solo se permite con SHIELD_ENV=dev")
	}
	if *exportDir == "" && !*dev {
		return fmt.Errorf("falta --export-root-dir: la clave de la CA raíz no se guarda en el servidor: %w", errUsage)
	}
	sealer, err := e.sealer()
	if err != nil {
		return err
	}
	owner, err := e.dbParams(true)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	exists, err := postgres.PKIExists(ctx, owner)
	if err != nil {
		return fmt.Errorf("%w (¿corriste `shieldd migrate`?)", err)
	}
	if exists && !*force {
		return errors.New("la PKI ya está inicializada: usá --force para reemplazarla (invalida los certificados de TODOS los agentes)")
	}
	now := time.Now().UTC()
	b, err := pki.Generate(now)
	if err != nil {
		return err
	}
	rootPEM := pki.CertPEM(b.RootCert.Raw)
	issPEM := pki.CertPEM(b.IssuingCert.Raw)
	issKeyPEM, err := pki.MarshalKeyPEM(b.IssuingKey)
	if err != nil {
		return err
	}
	rootKeyPEM, err := pki.MarshalKeyPEM(b.RootKey)
	if err != nil {
		return err
	}
	sealed, err := sealer.Seal(issKeyPEM, PKIKeyAAD)
	if err != nil {
		return err
	}
	// Primero se exporta la raíz: si falla, no queda una PKI sin respaldo.
	if *exportDir != "" {
		if err := os.MkdirAll(*exportDir, 0o700); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(*exportDir, "shield-root-ca.key"), rootKeyPEM, 0o600); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(*exportDir, "shield-root-ca.pem"), rootPEM, 0o644); err != nil {
			return err
		}
	}
	if err := postgres.SavePKI(ctx, owner, postgres.PKIRecord{RootCertPEM: string(rootPEM), IssuingCertPEM: string(issPEM), IssuingKeyEnc: sealed}, *force); err != nil {
		return err
	}
	if err := os.MkdirAll(e.cfg.SecretsDir, 0o700); err != nil {
		return err
	}
	caFile := filepath.Join(e.cfg.SecretsDir, "agents_ca.pem")
	if err := writeFile(caFile, append(append([]byte{}, issPEM...), rootPEM...), 0o644); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(e.cfg.SecretsDir, "root_ca.pem"), rootPEM, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "PKI de agentes inicializada.\n  cadena de CA para Caddy (client_auth): %s\n", caFile)
	if *dev {
		if err := writeFile(filepath.Join(e.cfg.SecretsDir, "root_ca.key"), rootKeyPEM, 0o600); err != nil {
			return err
		}
		hosts := []string{"localhost", "127.0.0.1", "::1"}
		if e.cfg.AgentsDomain != "" {
			hosts = append(hosts, e.cfg.AgentsDomain)
		}
		certPEM, keyPEM, err := pki.IssueServerCert(b.RootCert, b.RootKey, hosts, now)
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(e.cfg.SecretsDir, "agents_server.pem"), certPEM, 0o644); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(e.cfg.SecretsDir, "agents_server.key"), keyPEM, 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "  dev: clave raíz y certificado TLS de prueba (agents_server.pem/.key) en %s\n", e.cfg.SecretsDir)
	}
	if *exportDir != "" {
		fmt.Fprintf(stdout, "  clave de la CA raíz exportada en %s\n  IMPORTANTE: movela a un medio fuera de línea y borrala de este servidor.\n", *exportDir)
	}
	if exists {
		fmt.Fprintln(stdout, "  Se reemplazó la PKI anterior: todos los agentes tienen que volver a enrolarse.")
	}
	return nil
}

func writeFile(path string, data []byte, perm os.FileMode) error {
	if err := os.WriteFile(path, data, perm); err != nil {
		return fmt.Errorf("no se pudo escribir %q: %w", path, err)
	}
	return nil
}

// ---------- bootstrap ----------

func cmdBootstrap(envFile string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	adminEmail := fs.String("platform-admin-email", "", "email del platform_admin")
	adminPWFile := fs.String("platform-admin-password-file", "", "archivo con la contraseña del platform_admin (si no, se lee de stdin)")
	fs.StringVar(adminEmail, "admin-email", "", "alias de --platform-admin-email")
	fs.StringVar(adminPWFile, "admin-password-file", "", "alias de --platform-admin-password-file")
	tenantName := fs.String("tenant-name", "", "nombre del primer tenant (opcional)")
	ownerEmail := fs.String("owner-email", "", "email del owner del primer tenant")
	ownerPWFile := fs.String("owner-password-file", "", "archivo con la contraseña del owner (si no, se lee de stdin)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("argumentos de más: %v (las contraseñas nunca van como argumento): %w", fs.Args(), errUsage)
	}
	if *adminEmail == "" && *tenantName == "" {
		return fmt.Errorf("falta --platform-admin-email (y/o --tenant-name con --owner-email): %w", errUsage)
	}
	if (*tenantName == "") != (*ownerEmail == "") {
		return fmt.Errorf("--tenant-name y --owner-email van juntos: %w", errUsage)
	}
	e, err := loadEnv(envFile, stderr, app.NeedDBApp, app.NeedMasterKey)
	if err != nil {
		return err
	}
	defer e.close()
	in := bufio.NewReader(stdin)
	readPW := func(file, who string) (string, error) {
		if file != "" {
			b, err := app.ReadOneShotSecret(e.cfg, "--"+who+"-password-file", file, e.log)
			return string(b), err
		}
		fmt.Fprintf(stderr, "contraseña del %s (una línea por stdin): ", who)
		line, err := in.ReadString('\n')
		if err != nil && !(errors.Is(err, io.EOF) && line != "") {
			return "", fmt.Errorf("no se pudo leer la contraseña del %s de stdin", who)
		}
		fmt.Fprintln(stderr)
		return strings.TrimRight(line, "\r\n"), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	db, err := e.openApp(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	sealer, err := e.sealer()
	if err != nil {
		return err
	}
	svc := e.services(db, sealer, nil)

	if *adminEmail != "" {
		pw, err := readPW(*adminPWFile, "platform-admin")
		if err != nil {
			return err
		}
		t, err := svc.BootstrapPlatform(ctx, *adminEmail, pw)
		if e2, ok := domain.AsError(err); ok && e2.Code == domain.CodeConflict {
			fmt.Fprintln(stdout, "El tenant de plataforma ya existía: no se cambió nada.")
		} else if err != nil {
			return err
		} else {
			fmt.Fprintf(stdout, "Tenant de plataforma creado (%s) con platform_admin %s.\n", t.ID, app.NormalizeEmail(*adminEmail))
		}
	}
	if *tenantName != "" {
		pw, err := readPW(*ownerPWFile, "owner")
		if err != nil {
			return err
		}
		t, err := svc.CreateTenant(ctx, nil, app.NewTenantInput{Name: *tenantName, OwnerEmail: *ownerEmail, OwnerPassword: pw})
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Tenant %q creado (%s) con owner %s y política v1 firmada.\n", t.Name, t.ID, app.NormalizeEmail(*ownerEmail))
	}
	fmt.Fprintln(stdout, "En el primer login cada usuario enrola su TOTP antes de ver datos.")
	return nil
}

// ---------- enroll-token ----------

func cmdEnrollToken(envFile string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "create" {
		return fmt.Errorf("uso: enroll-token create --tenant <nombre> [--count N] [--ttl-hours H] [--label L] [--out <archivo>]: %w", errUsage)
	}
	fs := flag.NewFlagSet("enroll-token create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tenant := fs.String("tenant", "", "nombre del tenant de cliente")
	count := fs.Int("count", 1, "cantidad de tokens (1 a 500)")
	ttl := fs.Int("ttl-hours", 24, "vigencia en horas (1 a 72)")
	label := fs.String("label", "", "etiqueta")
	out := fs.String("out", "", "archivo donde escribir los tokens, uno por línea (si no, salida estándar)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *tenant == "" || fs.NArg() > 0 {
		return fmt.Errorf("falta --tenant (o sobran argumentos): %w", errUsage)
	}
	e, err := loadEnv(envFile, stderr, app.NeedDBApp, app.NeedMasterKey)
	if err != nil {
		return err
	}
	defer e.close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	db, err := e.openApp(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	sealer, err := e.sealer()
	if err != nil {
		return err
	}
	toks, err := e.services(db, sealer, nil).CreateEnrollmentTokensCLI(ctx, *tenant, *count, *ttl, *label)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, t := range toks {
		b.WriteString(t.Token)
		b.WriteString("\n")
	}
	if *out == "" {
		fmt.Fprint(stdout, b.String())
	} else {
		if err := writeFile(*out, []byte(b.String()), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%d token(s) de un solo uso escritos en %s; vencen %s.\n", len(toks), *out, toks[0].ExpiresAt.Format(time.RFC3339))
	}
	return nil
}

// ---------- healthcheck ----------

func cmdHealthcheck(envFile string, args []string, stdout io.Writer) error {
	if envFile != "" {
		if err := app.ApplyEnvFile(envFile); err != nil {
			return err
		}
	}
	listen := os.Getenv("SHIELD_API_LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("SHIELD_API_LISTEN inválido: %w", err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if len(args) == 0 || args[0] != "-q" {
		fmt.Fprintln(stdout, strings.TrimSpace(string(body)))
	}
	return nil
}
