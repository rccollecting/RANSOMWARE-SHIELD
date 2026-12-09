package main

import (
	"fmt"
	"io"

	"ransomware-shield/server/internal/adapters/pki"
)

// secretsWarnings lists configuration problems that do not stop the server but
// weaken it. /readyz reports the same list.
func secretsWarnings(secretsDir string) []string {
	if secretsDir != "" && pki.RootKeyInDir(secretsDir) {
		return []string{"the root CA private key is on the server in " + secretsDir +
			": move it to offline media and delete it (docs/runbooks/secrets.md)"}
	}
	return nil
}

// doctorCommand prints the health findings that need an operator. It warns
// but never fails: a root key left on the server must not take the platform down.
func doctorCommand(out io.Writer, getenv func(string) string) error {
	warnings := secretsWarnings(getenv("SHIELD_SECRETS_DIR"))
	for _, w := range warnings {
		_, _ = fmt.Fprintln(out, "WARN:", w)
	}
	if len(warnings) == 0 {
		_, _ = fmt.Fprintln(out, "OK: no findings")
	}
	return nil
}
