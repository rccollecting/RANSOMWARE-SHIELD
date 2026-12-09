//go:build windows

package app

import "os"

// checkSecretPerms en Windows no inspecciona la ACL: el runbook de despliegue
// nativo exige que la carpeta de secretos tenga acceso solo para SYSTEM,
// Administrators y la cuenta del servicio.
func checkSecretPerms(_ string, _ os.FileInfo) error { return nil }
