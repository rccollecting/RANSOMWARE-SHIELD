package app

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

// secretEnvVars son secretos que NUNCA se leen de variables de entorno
// (design §18.5): solo de su variante *_FILE.
var secretEnvVars = []struct{ env, file string }{
	{"SHIELD_MASTER_KEY", "SHIELD_MASTER_KEY_FILE"},
	{"POSTGRES_PASSWORD", "POSTGRES_PASSWORD_FILE"},
	{"SHIELD_DB_APP_PASSWORD", "SHIELD_DB_APP_PASSWORD_FILE"},
	{"SMTP_PASSWORD", "SMTP_PASSWORD_FILE"},
	{"ABUSECH_AUTH_KEY", "ABUSECH_AUTH_KEY_FILE"},
	{"ANTHROPIC_API_KEY", "ANTHROPIC_API_KEY_FILE"},
}

// CheckSecretEnv falla en producción si algún secreto está en el entorno y
// nombra la variable y su reemplazo *_FILE. En dev solo advierte (y la
// variable se ignora igual).
func CheckSecretEnv(c Config, getenv Getenv, log *slog.Logger) error {
	for _, s := range secretEnvVars {
		if getenv(s.env) == "" {
			continue
		}
		if c.IsDev() {
			if log != nil {
				log.Warn("secreto en variable de entorno: se ignora, los secretos se leen solo de archivo", "variable", s.env, "usar", s.file)
			}
			continue
		}
		return fmt.Errorf("la variable %s está definida en el entorno: en producción los secretos solo se leen de archivo; "+
			"borrala y usá %s", s.env, s.file)
	}
	return nil
}

// ReadSecret lee un secreto del archivo path (indicado por la variable
// fileVar). Fuera de Windows, un archivo legible por otros se rechaza en
// producción. Recorta el salto de línea final. Nunca loguea el valor.
func ReadSecret(c Config, fileVar, path string, log *slog.Logger) ([]byte, error) {
	return readSecret(c, fileVar, path, log, true)
}

// ReadOneShotSecret lee un secreto de un solo uso (contraseñas iniciales de
// bootstrap en un archivo temporal): los permisos amplios solo se advierten.
func ReadOneShotSecret(c Config, what, path string, log *slog.Logger) ([]byte, error) {
	return readSecret(c, what, path, log, false)
}

func readSecret(c Config, fileVar, path string, log *slog.Logger, strict bool) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("falta la variable obligatoria: %s (%s)", fileVar, varDocs[fileVar])
	}
	st, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s apunta a %q, que no existe", fileVar, path)
		}
		return nil, fmt.Errorf("%s: no se pudo leer %q: %w", fileVar, path, err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("%s apunta a un directorio (%q), no a un archivo", fileVar, path)
	}
	if err := checkSecretPerms(path, st); err != nil {
		if strict && !c.IsDev() {
			return nil, fmt.Errorf("el archivo secreto %q (%s) %v: dejalo en 0400 o 0600 y con el dueño del proceso", path, fileVar, err)
		}
		if log != nil {
			log.Warn("permisos amplios en un archivo secreto", "archivo", path, "variable", fileVar)
		}
	}
	b, err := os.ReadFile(path) // #nosec G304 -- ruta de configuración del operador
	if err != nil {
		return nil, fmt.Errorf("%s: no se pudo leer %q: %w", fileVar, path, err)
	}
	s := strings.TrimRight(strings.TrimPrefix(string(b), "\uFEFF"), "\r\n")
	if s == "" {
		return nil, fmt.Errorf("el archivo secreto %q (%s) está vacío", path, fileVar)
	}
	return []byte(s), nil
}
