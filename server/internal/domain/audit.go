package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"
)

// GenesisHash es el prev_hash de la primera entrada de cada tenant.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEntry es una entrada del audit_log (append-only, encadenada por hash).
type AuditEntry struct {
	ID            int64
	TenantID      string
	Seq           int64
	TS            time.Time // se trunca a microsegundos (precisión de Postgres)
	ActorID       string
	Actor         string // email del actor (instantánea) o "system" / "agent:<id>"
	SecondActorID string
	Action        string
	Target        string
	SourceIP      string
	Payload       []byte // JSON exacto que se hashea y se guarda como texto
	PrevHash      string
	Hash          string
}

// ComputeHash calcula el hash de la entrada encadenado con PrevHash. Cada
// campo va con su largo delante para que no haya ambigüedad de separadores.
func (e AuditEntry) ComputeHash() string {
	h := sha256.New()
	write := func(s string) {
		h.Write([]byte(strconv.Itoa(len(s))))
		h.Write([]byte{':'})
		h.Write([]byte(s))
		h.Write([]byte{'\n'})
	}
	write("shield-audit-v1")
	write(e.PrevHash)
	write(e.TenantID)
	write(strconv.FormatInt(e.Seq, 10))
	write(e.TS.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano))
	write(e.ActorID)
	write(e.Actor)
	write(e.SecondActorID)
	write(e.Action)
	write(e.Target)
	write(e.SourceIP)
	write(string(e.Payload))
	return hex.EncodeToString(h.Sum(nil))
}

// Seal completa Seq, PrevHash y Hash a partir de la entrada anterior.
func (e *AuditEntry) Seal(prevSeq int64, prevHash string) {
	if prevHash == "" {
		prevHash = GenesisHash
	}
	e.Seq = prevSeq + 1
	e.PrevHash = prevHash
	e.TS = e.TS.UTC().Truncate(time.Microsecond)
	if len(e.Payload) == 0 {
		e.Payload = []byte("{}")
	}
	e.Hash = e.ComputeHash()
}

// VerifyAuditChain verifica una cadena completa ordenada por Seq ascendente:
// cada hash recalculado coincide y cada prev_hash apunta al anterior.
// Devuelve la posición de la primera entrada rota, o -1 si está sana.
func VerifyAuditChain(entries []AuditEntry) int {
	prev := GenesisHash
	var prevSeq int64
	for i, e := range entries {
		if e.PrevHash != prev || e.Seq != prevSeq+1 || e.ComputeHash() != e.Hash {
			return i
		}
		prev = e.Hash
		prevSeq = e.Seq
	}
	return -1
}
