package app

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// secretVars are the secrets the control plane knows. Each one is read from
// NAME_FILE; NAME in the environment is refused when SHIELD_ENV=production
// (design 18.5).
var secretVars = []string{
	"SHIELD_MASTER_KEY",
	"SHIELD_MASTER_KEY_PREVIOUS",
	"POSTGRES_PASSWORD",
	"SHIELD_DB_APP_PASSWORD",
	"SMTP_PASSWORD",
	"ABUSECH_AUTH_KEY",
	"ANTHROPIC_API_KEY",
	"PUSH_FCM_CREDENTIALS",
	"PUSH_APNS_KEY",
	"AUDIT_S3_ACCESS_KEY",
	"AUDIT_S3_SECRET_KEY",
}

// secretResolver resolves secrets without ever logging or returning values in errors.
type secretResolver struct {
	getenv     func(string) string
	production bool
	log        *slog.Logger
}

// get returns the secret NAME, or "" if neither NAME nor NAME_FILE is set.
func (r secretResolver) get(name string) (string, error) {
	fileVar := name + "_FILE"
	if path := r.getenv(fileVar); path != "" {
		return r.readFile(fileVar, path)
	}
	if r.getenv(name) == "" {
		return "", nil
	}
	if r.production {
		return "", fmt.Errorf("%s is set in the environment, which is not allowed with SHIELD_ENV=production: use %s with a file mode 0400 or 0600", name, fileVar)
	}
	r.log.Warn("secret read from the environment; use a *_FILE variable outside dev", "variable", name)
	return r.getenv(name), nil
}

func (r secretResolver) readFile(fileVar, path string) (string, error) {
	if r.production {
		if err := checkSecretPermissions(path); err != nil {
			return "", fmt.Errorf("%s: %w", fileVar, err)
		}
	} else if err := checkSecretPermissions(path); err != nil {
		r.log.Warn("insecure secret file", "variable", fileVar, "file", path, "problem", err.Error())
	}
	b, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- path is operator-controlled configuration
	if err != nil {
		return "", fmt.Errorf("%s: cannot read %s: %w", fileVar, path, err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}
