package domain

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 usa HMAC-SHA1 (lo que soportan las apps de autenticación); no es un hash de contraseñas
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Parámetros TOTP (RFC 6238): HMAC-SHA1, 6 dígitos, paso de 30 s.
const (
	TOTPDigits = 6
	TOTPPeriod = 30
	// TOTPSkew es la tolerancia en pasos a cada lado (±30 s).
	TOTPSkew = 1
	// TOTPIssuer aparece en la app de autenticación.
	TOTPIssuer = "Ransomware Shield"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret genera un secreto de 20 bytes en base32 sin relleno.
func NewTOTPSecret() string {
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("domain: sin entropía del sistema: " + err.Error())
	}
	return b32.EncodeToString(b[:])
}

// TOTPURL arma el otpauth:// para el código QR.
func TOTPURL(secret, account string) string {
	label := url.PathEscape(TOTPIssuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", TOTPIssuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(TOTPDigits))
	q.Set("period", fmt.Sprint(TOTPPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// TOTPStep devuelve el número de paso de t.
func TOTPStep(t time.Time) int64 { return t.Unix() / TOTPPeriod }

// TOTPCode calcula el código de secret (base32) para el paso step.
func TOTPCode(secret string, step int64, digits int) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		// tolera secretos con relleno
		key, err = base32.StdEncoding.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
		if err != nil {
			return "", fmt.Errorf("secreto TOTP inválido")
		}
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) // #nosec G115 -- el paso es positivo
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod), nil
}

// VerifyTOTP comprueba code contra secret en now con ±TOTPSkew pasos y
// anti-reuso: solo acepta pasos MAYORES que lastStep. Devuelve el paso
// aceptado (para guardarlo como nuevo lastStep).
func VerifyTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != TOTPDigits {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	cur := TOTPStep(now)
	var matched int64 = -1
	for d := int64(-TOTPSkew); d <= TOTPSkew; d++ {
		step := cur + d
		want, err := TOTPCode(secret, step, TOTPDigits)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && step > matched {
			matched = step
		}
	}
	if matched < 0 || matched <= lastStep {
		return 0, false
	}
	return matched, true
}
