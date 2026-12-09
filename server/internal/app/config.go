package app

import (
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
)

// Config is the process configuration read from the environment.
type Config struct {
	Env            string // "production" (default) or "dev"
	ListenAddr     string
	DB             DBConfig
	MasterKey      string         // base64, from SHIELD_MASTER_KEY_FILE; never logged
	TrustedProxies []netip.Prefix // SHIELD_TRUSTED_PROXIES: CIDRs whose X-Forwarded-For is believed (empty by default)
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
	return LoadWith(getenv, slog.Default())
}

// LoadWith is Load with an explicit logger for warnings (never logs values).
func LoadWith(getenv func(string) string, log *slog.Logger) (Config, error) {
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

	// Resolve every known secret, not only the ones this subcommand uses, so a
	// forbidden environment secret is always refused in production.
	res := secretResolver{getenv: getenv, production: cfg.Env == "production", log: log}
	secrets := make(map[string]string, len(secretVars))
	for _, name := range secretVars {
		v, err := res.get(name)
		if err != nil {
			return Config{}, err
		}
		secrets[name] = v
	}
	if secrets["POSTGRES_PASSWORD"] == "" {
		return Config{}, fmt.Errorf("missing required variable POSTGRES_PASSWORD (or POSTGRES_PASSWORD_FILE)")
	}
	cfg.DB.OwnerPassword = secrets["POSTGRES_PASSWORD"]
	cfg.DB.AppPassword = secrets["SHIELD_DB_APP_PASSWORD"] // optional here: only gives the app role a login
	cfg.MasterKey = secrets["SHIELD_MASTER_KEY"]
	proxies, err := ParseCIDRs(getenv("SHIELD_TRUSTED_PROXIES"))
	if err != nil {
		return Config{}, err
	}
	cfg.TrustedProxies = proxies
	return cfg, nil
}

// MasterKeyBytes decodes the base64 master key and checks it is 32 bytes.
func (c Config) MasterKeyBytes() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(c.MasterKey)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("SHIELD_MASTER_KEY must be 32 bytes in base64")
	}
	return key, nil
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
