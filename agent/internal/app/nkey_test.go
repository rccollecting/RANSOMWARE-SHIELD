package app_test

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"

	"ransomware-shield/agent/internal/app"
)

func TestNKeyEncodingShape(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{7}, 32)
	s1 := app.EncodeNKeySeed(seed)
	s2 := app.EncodeNKeySeed(bytes.Repeat([]byte{8}, 32))
	if len(s1) != 58 || !strings.HasPrefix(s1, "SU") || s1 == s2 {
		t.Errorf("seed encoding: %q / %q", s1, s2)
	}
	// crc16 must change with content: flip one char in the middle.
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	p := app.EncodeNKeyPublic(pub)
	if len(p) != 56 || p[0] != 'U' {
		t.Errorf("public encoding: %q", p)
	}
	flip := "A"
	if p[20] == 'A' {
		flip = "B"
	}
	if !app.NKeyChecksumOK(p) || app.NKeyChecksumOK(p[:20]+flip+p[21:]) {
		t.Error("checksum does not detect corruption")
	}
}
