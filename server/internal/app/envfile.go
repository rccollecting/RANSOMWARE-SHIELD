package app

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// ParseEnvFile lee líneas KEY=VALUE. Acepta comentarios con #, líneas vacías,
// el prefijo `export ` y valores entre comillas simples o dobles.
func ParseEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path) // #nosec G304 -- ruta indicada por el operador con --env-file
	if err != nil {
		return nil, fmt.Errorf("no se pudo abrir el archivo de entorno %q: %w", path, err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" || strings.ContainsAny(k, " \t") {
			return nil, fmt.Errorf("%s:%d: se esperaba KEY=VALUE", path, n)
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// ApplyEnvFile carga el archivo en el entorno del proceso (los valores del
// archivo mandan: así el servicio de Windows es predecible).
func ApplyEnvFile(path string) error {
	vals, err := ParseEnvFile(path)
	if err != nil {
		return err
	}
	for k, v := range vals {
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}
