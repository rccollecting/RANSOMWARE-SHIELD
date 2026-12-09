package app

import (
	"encoding/base32"
	"net/url"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 secret "12345678901234567890" (6 digit tails of the 8 digit vectors).
var rfcSecret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	for _, v := range []struct {
		at   int64
		code string
		step int64
	}{
		{59, "287082", 1},
		{1111111109, "081804", 37037036},
		{1234567890, "005924", 41152263},
	} {
		step, ok := VerifyTOTP(rfcSecret, v.code, time.Unix(v.at, 0))
		if !ok || step != v.step {
			t.Errorf("t=%d code %s: ok=%v step=%d, want ok step %d", v.at, v.code, ok, step, v.step)
		}
	}
}

func TestTOTPWindowAndRejections(t *testing.T) {
	at := time.Unix(1111111109, 0)
	if _, ok := VerifyTOTP(rfcSecret, "081804", at.Add(25*time.Second)); !ok {
		t.Error("previous step must be accepted (clock skew)")
	}
	if _, ok := VerifyTOTP(rfcSecret, "081804", at.Add(70*time.Second)); ok {
		t.Error("a code two steps old must be rejected")
	}
	for _, bad := range []string{"", "08180", "0818040", "abcdef", "081805"} {
		if _, ok := VerifyTOTP(rfcSecret, bad, at); ok {
			t.Errorf("code %q must be rejected", bad)
		}
	}
	if _, ok := VerifyTOTP("not base32 !!", "081804", at); ok {
		t.Error("invalid secret must be rejected")
	}
}

func TestNewTOTPSecretAndURI(t *testing.T) {
	a, err := NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewTOTPSecret()
	if a == b || len(a) != 32 {
		t.Errorf("secrets must be random 160 bit base32: %q %q", a, b)
	}
	u, err := url.Parse(TOTPURI("Ransomware Shield", "ana@a.test", a))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Query().Get("secret") != a || u.Query().Get("issuer") != "Ransomware Shield" {
		t.Errorf("bad otpauth uri: %s", u)
	}
	// A freshly generated secret must verify its own current code.
	now := time.Now()
	code, err := TOTPCodeAt(a, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := VerifyTOTP(a, code, now); !ok {
		t.Error("own code must verify")
	}
}
