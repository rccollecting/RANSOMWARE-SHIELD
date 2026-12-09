package app

import (
	"bytes"
	"crypto/rand"
	"net/http"
	"testing"

	"ransomware-shield/server/internal/keyring"
)

func TestEnrolledTOTPSecretIsVersionedAndBoundToTheUser(t *testing.T) {
	e := newAuthEnv(t)
	c, csrf := e.login(t, "new@a.test", "new-pw-123456", "")
	if rec := e.do("POST", "/api/v1/auth/totp/enroll", "", c, csrf); rec.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	sealed := e.store.pending["u-new"]
	if !bytes.HasPrefix(sealed, []byte("v1:")) {
		t.Fatalf("pending secret is not in the versioned format: %.4q", sealed)
	}
	// The same bytes under another user must not open.
	if _, _, err := e.auth.keys().Open(TOTPContext("u-viewer"), nil, sealed); err == nil {
		t.Error("a TOTP secret opened for a different user")
	}
}

func TestLoginWorksWithLegacyAndOldVersionSecretsDuringRotationWindow(t *testing.T) {
	e := newAuthEnv(t) // owner@a.test holds a legacy (unversioned) secret sealed with testMasterKey
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		t.Fatal(err)
	}
	ring, err := keyring.New(2, map[int][]byte{1: testMasterKey, 2: newKey})
	if err != nil {
		t.Fatal(err)
	}
	e.auth.Keys = ring
	// viewer: a v1 value bound to the user, as 1.13b enrollments produce.
	oldRing, _ := keyring.New(1, map[int][]byte{1: testMasterKey})
	v1, err := oldRing.Seal(TOTPContext("u-viewer"), []byte(viewerSecret))
	if err != nil {
		t.Fatal(err)
	}
	e.store.byID("u-viewer").TOTPSecretEnc = v1

	e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	e.nextStep()
	e.login(t, "viewer@a.test", "viewer-pw-123", viewerSecret)
}
