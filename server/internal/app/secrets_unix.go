//go:build !windows

package app

import (
	"errors"
	"os"
)

// checkSecretPerms rechaza archivos secretos legibles por otros o escribibles
// por el grupo. Se permite lectura de grupo (0440 root:65532 es el esquema de
// los secrets de Docker con el usuario sin privilegios del contenedor).
func checkSecretPerms(_ string, st os.FileInfo) error {
	if st.Mode().Perm()&0o027 != 0 {
		return errors.New("es legible por otros usuarios o escribible por el grupo (permisos " + st.Mode().Perm().String() + ")")
	}
	return nil
}
