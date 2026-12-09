// Package cryptox implementa los puertos criptográficos: cifrado en reposo con
// la master key (AES-256-GCM) y hash de contraseñas (argon2id).
package cryptox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// MasterKeySize es el tamaño de la master key (32 bytes, base64 en el archivo).
const MasterKeySize = 32

// sealVersion prefija cada valor cifrado. Permite rotar la master key más
// adelante (1.13b) sabiendo con qué versión se cifró cada valor.
const sealVersion = "v1"

// Sealer cifra con AES-256-GCM. El aad ata el valor a su contexto.
type Sealer struct {
	aead cipher.AEAD
}

// NewSealer arma un Sealer con una master key de 32 bytes.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != MasterKeySize {
		return nil, fmt.Errorf("la master key debe tener %d bytes (tiene %d)", MasterKeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: g}, nil
}

// ParseMasterKey decodifica el contenido del archivo de la master key.
func ParseMasterKey(content []byte) ([]byte, error) {
	s := strings.TrimSpace(string(content))
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			return nil, errors.New("la master key no es base64 válido")
		}
	}
	if len(key) != MasterKeySize {
		return nil, fmt.Errorf("la master key debe tener %d bytes en base64 (tiene %d)", MasterKeySize, len(key))
	}
	return key, nil
}

// GenerateMasterKey devuelve una master key nueva en base64.
func GenerateMasterKey() string {
	var b [MasterKeySize]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

// Seal cifra plain. Formato: "v1:" + base64(nonce || ciphertext).
func (s *Sealer) Seal(plain []byte, aad string) (string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := s.aead.Seal(nonce, nonce, plain, []byte(sealVersion+"|"+aad))
	return sealVersion + ":" + base64.StdEncoding.EncodeToString(out), nil
}

// Open descifra un valor de Seal con el mismo aad.
func (s *Sealer) Open(sealed string, aad string) ([]byte, error) {
	ver, b64, ok := strings.Cut(sealed, ":")
	if !ok || ver != sealVersion {
		return nil, errors.New("valor cifrado con formato o versión desconocidos")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, errors.New("valor cifrado mal formado")
	}
	ns := s.aead.NonceSize()
	if len(raw) < ns+s.aead.Overhead() {
		return nil, errors.New("valor cifrado demasiado corto")
	}
	plain, err := s.aead.Open(nil, raw[:ns], raw[ns:], []byte(sealVersion+"|"+aad))
	if err != nil {
		return nil, errors.New("no se pudo descifrar (master key incorrecta o valor alterado)")
	}
	return plain, nil
}
