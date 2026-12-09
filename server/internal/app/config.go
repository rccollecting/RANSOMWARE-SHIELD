// Package app contiene los casos de uso del plano de control (auth, política,
// enrolamiento, ingesta, incidentes, worker) y la configuración. Depende solo
// de domain y ports; los adaptadores se conectan en cmd/shieldd.
package app

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/contracts/policyguard"
)

// Modos de autenticación del listener de agentes.
const (
	AgentAuthProxyHeader = "proxy-header"
	AgentAuthDirectMTLS  = "direct-mtls"
)

// Entornos.
const (
	EnvProduction = "production"
	EnvDev        = "dev"
)

// DBSettings son los datos de conexión (las contraseñas van por archivo).
type DBSettings struct {
	Host              string
	Port              int
	Name              string
	OwnerUser         string
	OwnerPasswordFile string // POSTGRES_PASSWORD_FILE
	AppPasswordFile   string // SHIELD_DB_APP_PASSWORD_FILE
	SSLMode           string
}

// Config es la configuración de shieldd, leída del entorno.
type Config struct {
	Env               string
	DB                DBSettings
	MasterKeyFile     string
	SecretsDir        string
	AppDomain         string
	AgentsDomain      string
	AgentsURL         string
	PublicIPs         []string
	HeartbeatSeconds  int
	APIListen         string
	AgentListen       string
	AgentAuthMode     string
	TrustedProxyCIDRs []netip.Prefix
	AgentTLSCertFile  string
	AgentTLSKeyFile   string
	LogFile           string
	LogLevel          string
}

// IsDev informa si corre en modo desarrollo.
func (c Config) IsDev() bool { return c.Env == EnvDev }

// EffectiveAgentsURL devuelve la URL que reciben los agentes al enrolar.
func (c Config) EffectiveAgentsURL() string {
	if c.AgentsURL != "" {
		return strings.TrimRight(c.AgentsURL, "/")
	}
	if c.AgentsDomain != "" {
		return "https://" + c.AgentsDomain
	}
	return ""
}

// Getenv abstrae os.Getenv para tests.
type Getenv func(string) string

// varDocs describe cada variable para los mensajes de error.
var varDocs = map[string]string{
	"SHIELD_DB_HOST":              "host de PostgreSQL",
	"POSTGRES_PASSWORD_FILE":      "archivo con la contraseña del rol dueño (shield_owner)",
	"SHIELD_DB_APP_PASSWORD_FILE": "archivo con la contraseña del rol shield_app",
	"SHIELD_MASTER_KEY_FILE":      "archivo con la master key (32 bytes en base64)",
	"SHIELD_SECRETS_DIR":          "directorio de secretos (CA de agentes, claves exportadas en dev)",
	"SHIELD_APP_DOMAIN":           "dominio de la consola (app.<dominio>)",
	"SHIELD_AGENTS_DOMAIN":        "dominio del canal de agentes (agents.<dominio>) o SHIELD_AGENTS_URL",
	"SHIELD_AGENT_TLS_CERT_FILE":  "certificado TLS del listener de agentes (modo direct-mtls)",
	"SHIELD_AGENT_TLS_KEY_FILE":   "clave TLS del listener de agentes (modo direct-mtls)",
}

// LoadConfig lee y valida el formato de las variables. No exige las
// obligatorias: cada subcomando llama a Require con las suyas.
func LoadConfig(getenv Getenv) (Config, error) {
	get := func(k, def string) string {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			return def
		}
		return v
	}
	var errs []string
	c := Config{
		Env: strings.ToLower(get("SHIELD_ENV", EnvProduction)),
		DB: DBSettings{
			Host:              get("SHIELD_DB_HOST", ""),
			Name:              get("SHIELD_DB_NAME", "shield"),
			OwnerUser:         get("SHIELD_DB_OWNER_USER", "shield_owner"),
			OwnerPasswordFile: get("POSTGRES_PASSWORD_FILE", ""),
			AppPasswordFile:   get("SHIELD_DB_APP_PASSWORD_FILE", ""),
			SSLMode:           get("SHIELD_DB_SSLMODE", "prefer"),
		},
		MasterKeyFile:    get("SHIELD_MASTER_KEY_FILE", ""),
		SecretsDir:       get("SHIELD_SECRETS_DIR", ""),
		AppDomain:        get("SHIELD_APP_DOMAIN", ""),
		AgentsDomain:     get("SHIELD_AGENTS_DOMAIN", ""),
		AgentsURL:        get("SHIELD_AGENTS_URL", ""),
		APIListen:        get("SHIELD_API_LISTEN", ":8080"),
		AgentListen:      get("SHIELD_AGENT_LISTEN", ":8081"),
		AgentAuthMode:    get("SHIELD_AGENT_AUTH_MODE", AgentAuthProxyHeader),
		AgentTLSCertFile: get("SHIELD_AGENT_TLS_CERT_FILE", ""),
		AgentTLSKeyFile:  get("SHIELD_AGENT_TLS_KEY_FILE", ""),
		LogFile:          get("SHIELD_LOG_FILE", ""),
		LogLevel:         strings.ToLower(get("SHIELD_LOG_LEVEL", "info")),
	}
	if c.LogFile == "" {
		if dir := get("SHIELD_LOG_DIR", ""); dir != "" {
			c.LogFile = filepath.Join(dir, "shieldd.log")
		}
	}
	if c.Env != EnvProduction && c.Env != EnvDev {
		errs = append(errs, fmt.Sprintf("SHIELD_ENV=%q inválido: usá production o dev", c.Env))
	}
	port, err := strconv.Atoi(get("SHIELD_DB_PORT", "5432"))
	if err != nil || port < 1 || port > 65535 {
		errs = append(errs, "SHIELD_DB_PORT debe ser un puerto entre 1 y 65535")
	}
	c.DB.Port = port
	switch c.DB.SSLMode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		errs = append(errs, fmt.Sprintf("SHIELD_DB_SSLMODE=%q inválido", c.DB.SSLMode))
	}
	hb, err := strconv.Atoi(get("SHIELD_HEARTBEAT_SECONDS", "15"))
	if err != nil || hb < policyguard.HeartbeatMinSec || hb > policyguard.HeartbeatMaxSec {
		errs = append(errs, fmt.Sprintf("SHIELD_HEARTBEAT_SECONDS debe estar entre %d y %d", policyguard.HeartbeatMinSec, policyguard.HeartbeatMaxSec))
	}
	c.HeartbeatSeconds = hb
	for _, l := range []struct{ name, v string }{{"SHIELD_API_LISTEN", c.APIListen}, {"SHIELD_AGENT_LISTEN", c.AgentListen}} {
		if _, _, err := net.SplitHostPort(l.v); err != nil {
			errs = append(errs, fmt.Sprintf("%s=%q no es host:puerto", l.name, l.v))
		}
	}
	if c.AgentAuthMode != AgentAuthProxyHeader && c.AgentAuthMode != AgentAuthDirectMTLS {
		errs = append(errs, fmt.Sprintf("SHIELD_AGENT_AUTH_MODE=%q inválido: usá proxy-header o direct-mtls", c.AgentAuthMode))
	}
	if c.AgentsURL != "" {
		u, err := url.Parse(c.AgentsURL)
		if err != nil || (u.Scheme != "https" && !(c.Env == EnvDev && u.Scheme == "http")) || u.Host == "" {
			errs = append(errs, "SHIELD_AGENTS_URL debe ser una URL https:// absoluta")
		}
	}
	for _, raw := range splitList(get("SHIELD_PUBLIC_IPS", "")) {
		if _, err := policyguard.ParsePrefix(raw); err != nil {
			errs = append(errs, fmt.Sprintf("SHIELD_PUBLIC_IPS: %q no es una IP ni un prefijo", raw))
			continue
		}
		c.PublicIPs = append(c.PublicIPs, raw)
	}
	if len(c.PublicIPs) > policyguard.MaxIPEntries {
		errs = append(errs, fmt.Sprintf("SHIELD_PUBLIC_IPS admite hasta %d entradas", policyguard.MaxIPEntries))
	}
	for _, raw := range splitList(get("SHIELD_TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")) {
		p, err := policyguard.ParsePrefix(raw)
		if err != nil {
			errs = append(errs, fmt.Sprintf("SHIELD_TRUSTED_PROXY_CIDRS: %q no es un prefijo válido", raw))
			continue
		}
		c.TrustedProxyCIDRs = append(c.TrustedProxyCIDRs, p)
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, "SHIELD_LOG_LEVEL debe ser debug, info, warn o error")
	}
	if len(errs) > 0 {
		return c, errors.New("configuración inválida:\n  - " + strings.Join(errs, "\n  - "))
	}
	if vs := policyguard.Validate(serverIPsProbe(c)); len(vs) > 0 {
		for _, v := range vs {
			if strings.HasPrefix(v.Field, "server_ips") {
				return c, fmt.Errorf("SHIELD_PUBLIC_IPS no pasa los límites de la política: %s", v.Message)
			}
		}
	}
	return c, nil
}

// Requirement es un grupo de variables obligatorias de un subcomando.
type Requirement int

const (
	NeedDBApp Requirement = iota
	NeedDBOwner
	NeedMasterKey
	NeedSecretsDir
	NeedDomains
	NeedAgentTLS
)

// Require verifica que estén las variables obligatorias y devuelve un error
// que NOMBRA cada variable faltante (spec control-plane-deployment).
func (c Config) Require(reqs ...Requirement) error {
	var missing []string
	need := func(name, v string) {
		if strings.TrimSpace(v) == "" {
			missing = append(missing, name)
		}
	}
	for _, r := range reqs {
		switch r {
		case NeedDBApp:
			need("SHIELD_DB_HOST", c.DB.Host)
			need("SHIELD_DB_APP_PASSWORD_FILE", c.DB.AppPasswordFile)
		case NeedDBOwner:
			need("SHIELD_DB_HOST", c.DB.Host)
			need("POSTGRES_PASSWORD_FILE", c.DB.OwnerPasswordFile)
		case NeedMasterKey:
			need("SHIELD_MASTER_KEY_FILE", c.MasterKeyFile)
		case NeedSecretsDir:
			need("SHIELD_SECRETS_DIR", c.SecretsDir)
		case NeedDomains:
			need("SHIELD_APP_DOMAIN", c.AppDomain)
			if c.AgentsURL == "" {
				need("SHIELD_AGENTS_DOMAIN", c.AgentsDomain)
			}
		case NeedAgentTLS:
			if c.AgentAuthMode == AgentAuthDirectMTLS {
				need("SHIELD_AGENT_TLS_CERT_FILE", c.AgentTLSCertFile)
				need("SHIELD_AGENT_TLS_KEY_FILE", c.AgentTLSKeyFile)
			}
		}
	}
	if len(missing) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var lines []string
	for _, m := range missing {
		if seen[m] {
			continue
		}
		seen[m] = true
		lines = append(lines, fmt.Sprintf("%s (%s)", m, varDocs[m]))
	}
	return errors.New("falta la variable obligatoria: " + strings.Join(lines, "; "))
}

// serverIPsProbe arma una política por defecto con las IPs configuradas para
// validarlas con los mismos límites que aplica el agente.
func serverIPsProbe(c Config) shieldv1.Policy {
	p := shieldv1.DefaultPolicy()
	p.ServerIPs = append([]string{}, c.PublicIPs...)
	return p
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
