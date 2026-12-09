package cryptox

import (
	"encoding/base64"
	"strings"
	"testing"
)

var fast = Argon2Params{Memory: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestArgon2HashVerify(t *testing.T) {
	h := NewHasher(fast)
	enc, err := h.Hash("correcto caballo bateria")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$") {
		t.Fatalf("formato PHC inesperado: %s", enc)
	}
	if ok, err := h.Verify(enc, "correcto caballo bateria"); !ok || err != nil {
		t.Fatalf("contraseña correcta rechazada: %v", err)
	}
	if ok, _ := h.Verify(enc, "incorrecta"); ok {
		t.Fatal("contraseña incorrecta aceptada")
	}
	enc2, _ := h.Hash("correcto caballo bateria")
	if enc == enc2 {
		t.Fatal("la sal debería cambiar el hash")
	}
	for _, bad := range []string{"", "$argon2i$v=19$m=8192,t=1,p=1$AAAA$AAAA", "$argon2id$v=19$m=1,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=99999999,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		if ok, _ := h.Verify(bad, "x"); ok {
			t.Errorf("hash inválido aceptado: %q", bad)
		}
	}
	h.DummyVerify("x") // no debe entrar en pánico
}

func TestSealer(t *testing.T) {
	key, err := ParseMasterKey([]byte(GenerateMasterKey() + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := s.Seal([]byte("secreto"), "totp:u1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "secreto") || !strings.HasPrefix(sealed, "v1:") {
		t.Fatalf("cifrado inesperado: %s", sealed)
	}
	if got, err := s.Open(sealed, "totp:u1"); err != nil || string(got) != "secreto" {
		t.Fatalf("Open: %q %v", got, err)
	}
	if _, err := s.Open(sealed, "totp:u2"); err == nil {
		t.Fatal("un cifrado movido a otra fila (otro AAD) no debería abrir")
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, "v1:"))
	raw[len(raw)-1] ^= 1
	if _, err := s.Open("v1:"+base64.StdEncoding.EncodeToString(raw), "totp:u1"); err == nil {
		t.Fatal("un cifrado alterado no debería abrir")
	}
	other, _ := ParseMasterKey([]byte(GenerateMasterKey()))
	s2, _ := NewSealer(other)
	if _, err := s2.Open(sealed, "totp:u1"); err == nil {
		t.Fatal("otra master key no debería abrir")
	}
	for _, bad := range []string{"", "corta", base64.StdEncoding.EncodeToString(make([]byte, 16))} {
		if _, err := ParseMasterKey([]byte(bad)); err == nil {
			t.Errorf("master key inválida aceptada: %q", bad)
		}
	}
}
