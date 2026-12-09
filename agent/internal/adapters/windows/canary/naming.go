package canary

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// NamePrefix hace que los canarios queden primeros al ordenar por nombre
// (muchos cifradores recorren las carpetas en orden alfabético).
const NamePrefix = "!0"

var nameWords = []string{
	"Presupuesto", "Facturas", "Contratos", "Balance", "Nomina", "Proveedores",
	"Clientes", "Cuentas", "Inventario", "Impuestos", "Liquidacion", "Cobranzas",
}

// Period es el número de período de rotación que contiene now.
func Period(now time.Time, rotateDays int) int64 {
	if rotateDays <= 0 {
		rotateDays = 30
	}
	return now.Unix() / int64(rotateDays*86400)
}

// Name deriva el nombre de archivo y la semilla del contenido para un
// directorio, tipo y período. Con el secreto propio de cada instalación los
// nombres no se pueden predecir de un equipo a otro, y cambian en cada
// período (no se pueden fingerprintear).
func Name(secret []byte, dir, kind string, period int64) (string, uint64) {
	m := hmac.New(sha256.New, secret)
	fmt.Fprintf(m, "%s|%s|%d", strings.ToLower(strings.TrimRight(dir, `\`)), kind, period)
	sum := m.Sum(nil)
	word := nameWords[int(sum[0])%len(nameWords)]
	num := binary.BigEndian.Uint16(sum[1:3]) % 10000
	seed := binary.BigEndian.Uint64(sum[8:16])
	return fmt.Sprintf("%s%s_%04d.%s", NamePrefix, word, num, kind), seed
}

// LooksLikeCanary es el filtro barato del camino caliente: solo los nombres
// que empiezan con "!0" (también el nombre corto 8.3, "!0FACT~1.DOC").
func LooksLikeCanary(base string) bool { return strings.HasPrefix(base, NamePrefix) }
