package app

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// Config is the process configuration read from the environment.
type Config struct {
	Env        string // "production" (default) or "dev"
	ListenAddr string
	DB         DBConfig
}

// DBConfig holds Postgres connection settings. OwnerUser runs migrations,
// the app role (shield_app) serves requests.
type DBConfig struct {
	Host          string
	Port          string
	Name          string
	OwnerUser     string
	OwnerPassword string
	AppPassword   string
}

// Load reads the configuration. getenv is injected so tests need no process env.
// Errors always name the offending variable.
func Load(getenv func(string) string) (Config, error) {
	def := func(key, fallback string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return fallback
	}

	cfg := Config{
		Env:        def("SHIELD_ENV", "production"),
		ListenAddr: def("SHIELD_LISTEN_ADDR", ":8080"),
		DB: DBConfig{
			Host:      def("POSTGRES_HOST", "postgres"),
			Port:      def("POSTGRES_PORT", "5432"),
			Name:      def("POSTGRES_DB", "shield"),
			OwnerUser: def("POSTGRES_USER", "shield_owner"),
		},
	}
	if cfg.Env != "production" && cfg.Env != "dev" {
		return Config{}, fmt.Errorf("SHIELD_ENV must be \"production\" or \"dev\", got %q", cfg.Env)
	}

	pw, err := readPlainOrFile(getenv, "POSTGRES_PASSWORD")
	if err != nil {
		return Config{}, err
	}
	if pw == "" {
		return Config{}, fmt.Errorf("missing required variable POSTGRES_PASSWORD (or POSTGRES_PASSWORD_FILE)")
	}
	cfg.DB.OwnerPassword = pw

	// Optional here: only needed to give the app role a login.
	app, err := readPlainOrFile(getenv, "SHIELD_DB_APP_PASSWORD")
	if err != nil {
		return Config{}, err
	}
	cfg.DB.AppPassword = app
	return cfg, nil
}

// readPlainOrFile returns NAME, or the contents of NAME_FILE when NAME is empty.
func readPlainOrFile(getenv func(string) string, name string) (string, error) {
	if v := getenv(name); v != "" {
		return v, nil
	}
	path := getenv(name + "_FILE")
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-controlled configuration
	if err != nil {
		return "", fmt.Errorf("%s_FILE: cannot read %s: %w", name, path, err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// DSN builds a connection string for the given user and password.
func (d DBConfig) DSN(user, password string) string {
	u := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(user, password),
		Host:   net.JoinHostPort(d.Host, d.Port),
		Path:   "/" + d.Name,
	}
	return u.String()
}
