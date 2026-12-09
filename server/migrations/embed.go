// Package migrations embebe el esquema SQL (goose). Las migraciones corren
// como el rol dueño (shield_owner); los GRANT a shield_app los aplica
// `shieldd migrate` después de goose, para cubrir también tablas nuevas.
package migrations

import "embed"

// FS contiene los archivos *.sql de este directorio.
//
//go:embed *.sql
var FS embed.FS
