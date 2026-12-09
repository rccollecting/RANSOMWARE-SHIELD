package postgres

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

const scramIterations = 4096

// ValidateAppPassword exige una contraseña razonable y ASCII imprimible (sin
// SASLprep: así el verificador calculado acá coincide con el de Postgres).
func ValidateAppPassword(pw string) error {
	if len(pw) < 16 {
		return errors.New("la contraseña de shield_app debe tener al menos 16 caracteres (SHIELD_DB_APP_PASSWORD_FILE)")
	}
	for _, c := range pw {
		if c < 0x21 || c > 0x7e {
			return errors.New("la contraseña de shield_app debe ser ASCII imprimible sin espacios (SHIELD_DB_APP_PASSWORD_FILE)")
		}
	}
	return nil
}

// SCRAMVerifier calcula el verificador SCRAM-SHA-256 que guarda Postgres
// (RFC 5802/7677): SCRAM-SHA-256$<iter>:<salt>$<StoredKey>:<ServerKey>.
func SCRAMVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, scramIterations, 32)
	if err != nil {
		return "", err
	}
	clientKey := hmacSHA256(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := hmacSHA256(salted, "Server Key")
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", scramIterations, enc(salt), enc(stored[:]), enc(serverKey)), nil
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
