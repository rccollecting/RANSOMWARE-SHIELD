// Command shieldd es el plano de control de Ransomware Shield (Entrega 1).
//
// Uso: shieldd [--env-file <ruta>] <subcomando> [flags]
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// version se fija al compilar: -ldflags "-X main.version=1.0.0".
var version = "dev"

const usage = `shieldd: plano de control de Ransomware Shield

Uso:
  shieldd [--env-file <ruta>] <subcomando> [flags]

Subcomandos:
  api          API web/app (SHIELD_API_LISTEN) y canal de agentes (SHIELD_AGENT_LISTEN)
  worker       trabajos periódicos (hosts sin contacto, particiones, limpieza)
  all          api + worker en un solo proceso
  migrate      crea/actualiza el rol shield_app, aplica migraciones y GRANT (como el rol dueño)
  pki init     genera la CA raíz y la CA emisora de agentes
               [--export-root-dir <dir>] [--dev] [--force]
  bootstrap    crea el tenant de plataforma y su platform_admin; opcionalmente el primer tenant
               --platform-admin-email <email> [--platform-admin-password-file <ruta>]
               [--tenant-name <nombre> --owner-email <email> [--owner-password-file <ruta>]]
               (sin *-password-file, las contraseñas se leen de stdin, una por línea)
  enroll-token create --tenant <nombre> [--count N] [--ttl-hours H] [--label L] [--out <archivo>]
               tokens de enrolamiento de agentes desde el servidor (auditado como "cli")
  healthcheck  GET /healthz local; exit 0 si está sano
  version      muestra la versión
  service      install | uninstall | start | stop  (solo Windows; install exige --env-file)

Flags globales:
  --env-file <ruta>   carga variables KEY=VALUE antes de leer la configuración
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// errUsage indica un error de uso (exit 2).
var errUsage = errors.New("uso inválido")

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Corriendo como servicio de Windows, el SCM nos llama con los argumentos
	// configurados al instalar (--env-file <ruta> all).
	if handled, code := runAsServiceIfNeeded(args); handled {
		return code
	}
	envFile, rest, err := parseGlobal(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		fmt.Fprint(stderr, usage)
		return 2
	}
	if len(rest) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, cargs := rest[0], rest[1:]
	var cerr error
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "shieldd %s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return 0
	case "api", "worker", "all":
		cerr = cmdServe(envFile, cmd, cargs, stderr)
	case "migrate":
		cerr = cmdMigrate(envFile, cargs, stderr)
	case "pki":
		cerr = cmdPKI(envFile, cargs, stdout, stderr)
	case "bootstrap":
		cerr = cmdBootstrap(envFile, cargs, stdin, stdout, stderr)
	case "enroll-token":
		cerr = cmdEnrollToken(envFile, cargs, stdout, stderr)
	case "healthcheck":
		cerr = cmdHealthcheck(envFile, cargs, stdout)
	case "service":
		cerr = cmdService(envFile, cargs, stdout)
	default:
		fmt.Fprintf(stderr, "subcomando desconocido: %q\n\n", cmd)
		fmt.Fprint(stderr, usage)
		return 2
	}
	if cerr != nil {
		if errors.Is(cerr, errUsage) {
			fmt.Fprintln(stderr, cerr)
			return 2
		}
		if !errors.Is(cerr, flag.ErrHelp) {
			fmt.Fprintln(stderr, "error:", cerr)
		}
		return 1
	}
	return 0
}

// parseGlobal separa --env-file del resto de los argumentos.
func parseGlobal(args []string) (envFile string, rest []string, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--env-file" || a == "-env-file":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--env-file necesita una ruta: %w", errUsage)
			}
			envFile = args[i+1]
			i++
		case strings.HasPrefix(a, "--env-file="):
			envFile = strings.TrimPrefix(a, "--env-file=")
		default:
			return envFile, args[i:], nil
		}
	}
	return envFile, nil, nil
}
