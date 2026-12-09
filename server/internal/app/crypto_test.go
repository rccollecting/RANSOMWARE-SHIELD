package app

import (
	"bytes"
	"strings"
	"testing"
)

func TestPasswordHashVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=") {
		t.Errorf("hash is not PHC argon2id: %q", h)
	}
	if !VerifyPassword(h, "correct horse battery staple") {
		t.Error("right password must verify")
	}
	if VerifyPassword(h, "correct horse battery stapl3") {
		t.Error("wrong password must not verify")
	}
	h2, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if h == h2 {
		t.Error("salt must make equal passwords hash differently")
	}
}

func TestVerifyPasswordRejectsMalformedHashes(t *testing.T) {
	for _, bad := range []string{"", "plain", "$argon2id$v=19$m=1,t=1,p=1$!!$!!", "$bcrypt$x$y", "$argon2id$v=19$m=65536,t=3,p=2$AAAA"} {
		if VerifyPassword(bad, "x") {
			t.Errorf("malformed hash %q verified", bad)
		}
	}
}

func TestSealOpen(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	sealed, err := Seal(key, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(key, sealed)
	if err != nil || string(got) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("open = %q, %v", got, err)
	}
	again, _ := Seal(key, []byte("JBSWY3DPEHPK3PXP"))
	if bytes.Equal(sealed, again) {
		t.Error("nonce must make each seal different")
	}
	if _, err := Open(bytes.Repeat([]byte{8}, 32), sealed); err == nil {
		t.Error("wrong key must fail")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := Open(key, sealed); err == nil {
		t.Error("tampered ciphertext must fail")
	}
	if _, err := Seal([]byte("short"), []byte("x")); err == nil {
		t.Error("key must be 32 bytes")
	}
}
