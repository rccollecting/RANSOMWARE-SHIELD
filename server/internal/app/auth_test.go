package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/keyring"
)

var testMasterKey = bytes.Repeat([]byte{9}, 32)

// testRing is testMasterKey as a version 1 keyring.
func testRing(t *testing.T) *keyring.Ring {
	t.Helper()
	r, err := keyring.New(1, map[int][]byte{1: testMasterKey})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// fakeStore is an in-memory Store.
type fakeStore struct {
	accounts map[string]*domain.Account // by email
	failed   map[string]int             // by user id
	sessions map[string]domain.Session  // by hex(token hash)
	pending  map[string][]byte          // sealed pending TOTP by user id
	lookups  int
	locks    []string
	created  []string
	disabled []string
	resets   []string
}

func (f *fakeStore) byID(id string) *domain.Account {
	for _, a := range f.accounts {
		if a.UserID == id {
			return a
		}
	}
	return nil
}

func (f *fakeStore) LookupLogin(_ context.Context, email string) (domain.Account, error) {
	f.lookups++
	if a, ok := f.accounts[email]; ok {
		return *a, nil
	}
	return domain.Account{}, domain.ErrNotFound
}

func (f *fakeStore) CreateSession(_ context.Context, a domain.Account, h []byte, csrf string, exp time.Time, pending bool) error {
	f.sessions[hex.EncodeToString(h)] = domain.Session{
		ID: "s-" + hex.EncodeToString(h)[:8], UserID: a.UserID, TenantID: a.TenantID, Role: a.Role, CSRFToken: csrf,
		ExpiresAt: exp, TOTPPending: pending, Email: "x@a.test",
	}
	return nil
}

func (f *fakeStore) LookupSession(_ context.Context, h []byte, now time.Time) (domain.Session, error) {
	s, ok := f.sessions[hex.EncodeToString(h)]
	if !ok || !now.Before(s.ExpiresAt) || f.byID(s.UserID).Disabled {
		return domain.Session{}, domain.ErrNotFound
	}
	return s, nil
}

func (f *fakeStore) RevokeSession(_ context.Context, p domain.Principal) error {
	for k, s := range f.sessions {
		if s.ID == p.SessionID {
			delete(f.sessions, k)
		}
	}
	return nil
}

func (f *fakeStore) CreateUser(_ context.Context, _ domain.Principal, email, _ string, _ domain.Role, _ string) (string, error) {
	f.created = append(f.created, email)
	return "new-id", nil
}

func (f *fakeStore) SetUserDisabled(_ context.Context, _ domain.Principal, id string, disabled bool, _ string) error {
	a := f.byID(id)
	if a == nil {
		return domain.ErrNotFound
	}
	a.Disabled = disabled
	f.disabled = append(f.disabled, id)
	return nil
}

func (f *fakeStore) Unlock(_ context.Context, _ domain.Principal, id, _ string) error {
	a := f.byID(id)
	if a == nil {
		return domain.ErrNotFound
	}
	a.LockedUntil = nil
	return nil
}

func (f *fakeStore) ResetTOTP(_ context.Context, _ domain.Principal, id, _ string) error {
	f.resets = append(f.resets, id)
	f.byID(id).TOTPSecretEnc = nil
	return nil
}

func (f *fakeStore) RegisterFailure(_ context.Context, p domain.Principal, now time.Time, _ string) (bool, error) {
	f.failed[p.UserID]++
	if f.failed[p.UserID] < MaxFailures {
		return false, nil
	}
	f.failed[p.UserID] = 0
	until := now.Add(LockDuration)
	f.byID(p.UserID).LockedUntil = &until
	f.locks = append(f.locks, p.UserID)
	return true, nil
}

func (f *fakeStore) ResetFailures(_ context.Context, p domain.Principal) error {
	f.failed[p.UserID] = 0
	return nil
}

func (f *fakeStore) BeginTOTPEnrollment(_ context.Context, p domain.Principal, sealed []byte) error {
	if len(f.byID(p.UserID).TOTPSecretEnc) != 0 {
		return domain.ErrAlreadyEnrolled
	}
	f.pending[p.UserID] = sealed
	return nil
}

func (f *fakeStore) PendingTOTP(_ context.Context, p domain.Principal) ([]byte, error) {
	if s, ok := f.pending[p.UserID]; ok {
		return s, nil
	}
	return nil, domain.ErrNotFound
}

func (f *fakeStore) CompleteTOTPEnrollment(_ context.Context, p domain.Principal, step int64, _ string) error {
	a := f.byID(p.UserID)
	a.TOTPSecretEnc, a.TOTPLastStep = f.pending[p.UserID], step
	for k, s := range f.sessions {
		if s.ID == p.SessionID {
			s.TOTPPending = false
			f.sessions[k] = s
		}
	}
	return nil
}

func (f *fakeStore) TOTPState(_ context.Context, p domain.Principal) ([]byte, int64, error) {
	a := f.byID(p.UserID)
	return a.TOTPSecretEnc, a.TOTPLastStep, nil
}

func (f *fakeStore) ConsumeTOTPStep(_ context.Context, p domain.Principal, step int64) (bool, error) {
	a := f.byID(p.UserID)
	if step <= a.TOTPLastStep {
		return false, nil
	}
	a.TOTPLastStep = step
	return true, nil
}

const (
	ownerSecret  = "JBSWY3DPEHPK3PXP"
	viewerSecret = "KRSXG5CTMVRXEZLU"
)

type authEnv struct {
	srv   http.Handler
	store *fakeStore
	now   time.Time
	auth  *Auth
}

func newAuthEnv(t *testing.T) *authEnv {
	t.Helper()
	hash := func(pw string) string {
		h, err := HashPassword(pw)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	seal := func(secret string) []byte {
		b, err := Seal(testMasterKey, []byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	e := &authEnv{now: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)}
	e.store = &fakeStore{
		accounts: map[string]*domain.Account{
			"owner@a.test":  {UserID: "u-owner", TenantID: "t-a", PasswordHash: hash("owner-pw-123"), Role: domain.RoleOwner, TOTPSecretEnc: seal(ownerSecret)},
			"owner2@a.test": {UserID: "u-owner2", TenantID: "t-a", PasswordHash: hash("owner2-pw-123"), Role: domain.RoleOwner, TOTPSecretEnc: seal(viewerSecret)},
			"viewer@a.test": {UserID: "u-viewer", TenantID: "t-a", PasswordHash: hash("viewer-pw-123"), Role: domain.RoleViewer, TOTPSecretEnc: seal(viewerSecret)},
			"new@a.test":    {UserID: "u-new", TenantID: "t-a", PasswordHash: hash("new-pw-123456"), Role: domain.RoleViewer},
			"root@p.test":   {UserID: "u-root", TenantID: "", PasswordHash: hash("root-pw-123456"), Role: domain.RolePlatformAdmin},
			"off@a.test":    {UserID: "u-off", TenantID: "t-a", PasswordHash: hash("off-pw-123"), Role: domain.RoleOwner, Disabled: true, TOTPSecretEnc: seal(ownerSecret)},
		},
		failed:   map[string]int{},
		sessions: map[string]domain.Session{},
		pending:  map[string][]byte{},
	}
	e.auth = &Auth{
		Store: e.store, Now: func() time.Time { return e.now }, TTL: time.Hour, MasterKey: testMasterKey,
		IPs: NewIPLimiter(IPAttempts, IPWindow, func() time.Time { return e.now }), Issuer: "Ransomware Shield",
	}
	mux := http.NewServeMux()
	e.auth.Routes(mux)
	mux.Handle("POST /api/v1/hosts/{id}/protected", e.auth.Authenticate(e.auth.Require(domain.ActionMarkProtected)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))))
	mux.Handle("GET /api/v1/hosts", e.auth.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })))
	e.srv = mux
	return e
}

func (e *authEnv) do(method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.7:4444"
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	e.srv.ServeHTTP(rec, req)
	return rec
}

func (e *authEnv) code(t *testing.T, secret string) string {
	t.Helper()
	c, err := TOTPCodeAt(secret, e.now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *authEnv) loginBody(email, pw, totp string) string {
	b, _ := json.Marshal(map[string]string{"email": email, "password": pw, "totp_code": totp})
	return string(b)
}

// login returns the session cookie and CSRF token of a successful login.
func (e *authEnv) login(t *testing.T, email, pw, secret string) (*http.Cookie, string) {
	t.Helper()
	totp := ""
	if secret != "" {
		totp = e.code(t, secret)
	}
	rec := e.do("POST", "/api/v1/auth/login", e.loginBody(email, pw, totp), nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s: status %d body %s", email, rec.Code, rec.Body)
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.CSRF == "" {
		t.Fatalf("login body: %s (%v)", rec.Body, err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookie {
			return c, out.CSRF
		}
	}
	t.Fatal("no session cookie")
	return nil, ""
}

// nextStep moves the clock to the next TOTP step so a fresh code is usable.
func (e *authEnv) nextStep() { e.now = e.now.Add(30 * time.Second) }

func TestLoginSetsHardenedHostCookie(t *testing.T) {
	e := newAuthEnv(t)
	c, _ := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	if c.Name != "__Host-session" || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("cookie not __Host- hardened: %+v", c)
	}
	if !c.Expires.Equal(e.now.Add(time.Hour)) {
		t.Errorf("cookie expires %v, want %v", c.Expires, e.now.Add(time.Hour))
	}
	if len(c.Value) < 40 {
		t.Errorf("session token too short: %d chars", len(c.Value))
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	e := newAuthEnv(t)
	var bodies []string
	for _, c := range [][3]string{
		{"owner@a.test", "wrong", ownerSecret},
		{"nobody@a.test", "owner-pw-123", ownerSecret},
		{"off@a.test", "off-pw-123", ownerSecret},
		{"owner@a.test", "owner-pw-123", "000000"},
	} {
		rec := e.do("POST", "/api/v1/auth/login", e.loginBody(c[0], c[1], func() string {
			if c[2] == "000000" {
				return c[2]
			}
			return e.code(t, c[2])
		}()), nil, "")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%v: status %d, want 401", c, rec.Code)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Errorf("%v: cookie set on failed login", c)
		}
		bodies = append(bodies, rec.Body.String())
	}
	for _, b := range bodies[1:] {
		if b != bodies[0] {
			t.Errorf("failure bodies differ: %q", bodies)
		}
	}
}

func TestViewerGets403OnMarkProtectedAndOwnerPasses(t *testing.T) {
	e := newAuthEnv(t)
	vc, vcsrf := e.login(t, "viewer@a.test", "viewer-pw-123", viewerSecret)
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", vc, vcsrf); rec.Code != http.StatusForbidden {
		t.Errorf("viewer: status %d, want 403", rec.Code)
	}
	oc, ocsrf := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", oc, ocsrf); rec.Code != http.StatusNoContent {
		t.Errorf("owner: status %d, want 204", rec.Code)
	}
}

func TestMiddlewareRejectsMissingExpiredAndCSRFless(t *testing.T) {
	e := newAuthEnv(t)
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no cookie: %d, want 401", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", &http.Cookie{Name: SessionCookie, Value: "forged"}, "x"); rec.Code != http.StatusUnauthorized {
		t.Errorf("forged cookie: %d, want 401", rec.Code)
	}
	c, csrf := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", c, ""); rec.Code != http.StatusForbidden {
		t.Errorf("missing CSRF: %d, want 403", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", c, csrf+"x"); rec.Code != http.StatusForbidden {
		t.Errorf("wrong CSRF: %d, want 403", rec.Code)
	}
	e.now = e.now.Add(2 * time.Hour) // past the TTL
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", c, csrf); rec.Code != http.StatusUnauthorized {
		t.Errorf("expired session: %d, want 401", rec.Code)
	}
}

func TestLogoutRevokesTheSession(t *testing.T) {
	e := newAuthEnv(t)
	c, csrf := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	if rec := e.do("POST", "/api/v1/auth/logout", "", c, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", c, csrf); rec.Code != http.StatusUnauthorized {
		t.Errorf("after logout: %d, want 401", rec.Code)
	}
}

func TestCreateUserNeedsManageUsersAndValidInput(t *testing.T) {
	e := newAuthEnv(t)
	body := `{"email":"fresh@a.test","password":"a-long-enough-pw","role":"viewer"}`

	vc, vcsrf := e.login(t, "viewer@a.test", "viewer-pw-123", viewerSecret)
	if rec := e.do("POST", "/api/v1/users", body, vc, vcsrf); rec.Code != http.StatusForbidden {
		t.Errorf("viewer creating user: %d, want 403", rec.Code)
	}
	oc, ocsrf := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	if rec := e.do("POST", "/api/v1/users", body, oc, ocsrf); rec.Code != http.StatusCreated || !bytes.Contains(rec.Body.Bytes(), []byte("new-id")) {
		t.Errorf("owner creating user: %d %s, want 201 with id", rec.Code, rec.Body)
	}
	for name, bad := range map[string]string{
		"platform role": `{"email":"x@a.test","password":"a-long-enough-pw","role":"platform_admin"}`,
		"unknown role":  `{"email":"x@a.test","password":"a-long-enough-pw","role":"root"}`,
		"short pw":      `{"email":"x@a.test","password":"short","role":"viewer"}`,
		"no email":      `{"password":"a-long-enough-pw","role":"viewer"}`,
	} {
		if rec := e.do("POST", "/api/v1/users", bad, oc, ocsrf); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
	if len(e.store.created) != 1 {
		t.Errorf("created users = %v, want exactly the valid one", e.store.created)
	}
}

func TestFirstLoginOfAnyRoleMustEnrollTOTPBeforeSeeingData(t *testing.T) {
	for _, tc := range []struct{ email, pw string }{
		{"new@a.test", "new-pw-123456"},
		{"root@p.test", "root-pw-123456"}, // platform_admin: no shortcut
	} {
		e := newAuthEnv(t)
		c, csrf := e.login(t, tc.email, tc.pw, "")

		if rec := e.do("GET", "/api/v1/hosts", "", c, ""); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "totp_enrollment_required") {
			t.Errorf("%s: data before TOTP: %d %s, want 403 totp_enrollment_required", tc.email, rec.Code, rec.Body)
		}
		rec := e.do("POST", "/api/v1/auth/totp/enroll", "", c, csrf)
		var enr struct{ Secret, URI string }
		if err := json.Unmarshal(rec.Body.Bytes(), &enr); rec.Code != http.StatusOK || err != nil || len(enr.Secret) != 32 ||
			!strings.HasPrefix(enr.URI, "otpauth://totp/") {
			t.Fatalf("%s: enroll: %d %s (%v)", tc.email, rec.Code, rec.Body, err)
		}
		bad := e.do("POST", "/api/v1/auth/totp/confirm", `{"code":"000000"}`, c, csrf)
		if bad.Code != http.StatusUnauthorized {
			t.Errorf("%s: wrong confirm code: %d, want 401", tc.email, bad.Code)
		}
		if rec := e.do("GET", "/api/v1/hosts", "", c, ""); rec.Code != http.StatusForbidden {
			t.Errorf("%s: still restricted after a wrong code: %d", tc.email, rec.Code)
		}
		ok := e.do("POST", "/api/v1/auth/totp/confirm", `{"code":"`+e.code(t, enr.Secret)+`"}`, c, csrf)
		if ok.Code != http.StatusNoContent {
			t.Fatalf("%s: confirm: %d %s", tc.email, ok.Code, ok.Body)
		}
		if rec := e.do("GET", "/api/v1/hosts", "", c, ""); rec.Code != http.StatusOK {
			t.Errorf("%s: after enrolling: %d, want 200", tc.email, rec.Code)
		}
		// From now on password alone is not enough.
		e.nextStep()
		if rec := e.do("POST", "/api/v1/auth/login", e.loginBody(tc.email, tc.pw, ""), nil, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: login without code after enrolling: %d, want 401", tc.email, rec.Code)
		}
		if rec := e.do("POST", "/api/v1/auth/totp/enroll", "", c, csrf); rec.Code != http.StatusConflict {
			t.Errorf("%s: enrolling twice: %d, want 409", tc.email, rec.Code)
		}
	}
}

func TestFiveFailuresLockTheAccountAndAnotherOwnerUnlocks(t *testing.T) {
	for name, attempt := range map[string]func(t *testing.T, e *authEnv) string{
		"password": func(t *testing.T, e *authEnv) string {
			return e.loginBody("owner@a.test", "wrong", e.code(t, ownerSecret))
		},
		"totp": func(t *testing.T, e *authEnv) string { return e.loginBody("owner@a.test", "owner-pw-123", "000000") },
	} {
		e := newAuthEnv(t)
		for i := 0; i < MaxFailures-1; i++ {
			e.do("POST", "/api/v1/auth/login", attempt(t, e), nil, "")
		}
		if len(e.store.locks) != 0 {
			t.Fatalf("%s: locked after only %d failures", name, MaxFailures-1)
		}
		e.do("POST", "/api/v1/auth/login", attempt(t, e), nil, "")
		if len(e.store.locks) != 1 {
			t.Fatalf("%s: %d failures must lock the account (locks=%v)", name, MaxFailures, e.store.locks)
		}

		lockedAt := e.now
		// Locked: even the right credentials are refused, and not evaluated as failures.
		right := e.loginBody("owner@a.test", "owner-pw-123", e.code(t, ownerSecret))
		if rec := e.do("POST", "/api/v1/auth/login", right, nil, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: login while locked: %d, want 401", name, rec.Code)
		}
		e.now = lockedAt.Add(LockDuration - time.Second)
		if rec := e.do("POST", "/api/v1/auth/login", e.loginBody("owner@a.test", "owner-pw-123", e.code(t, ownerSecret)), nil, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: still locked just before 15 min: %d, want 401", name, rec.Code)
		}
		e.now = lockedAt.Add(LockDuration)
		if rec := e.do("POST", "/api/v1/auth/login", e.loginBody("owner@a.test", "owner-pw-123", e.code(t, ownerSecret)), nil, ""); rec.Code != http.StatusOK {
			t.Errorf("%s: after 15 min: %d, want 200", name, rec.Code)
		}
	}
}

func TestOwnerUnlocksAnotherOwnerBeforeTheLockExpires(t *testing.T) {
	e := newAuthEnv(t)
	for i := 0; i < MaxFailures; i++ {
		e.do("POST", "/api/v1/auth/login", e.loginBody("owner@a.test", "wrong", ""), nil, "")
	}
	if len(e.store.locks) != 1 {
		t.Fatalf("setup: account not locked: %v", e.store.locks)
	}
	c, csrf := e.login(t, "owner2@a.test", "owner2-pw-123", viewerSecret)
	if rec := e.do("POST", "/api/v1/users/u-owner/unlock", "", c, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("unlock: %d %s", rec.Code, rec.Body)
	}
	e.nextStep()
	if rec := e.do("POST", "/api/v1/auth/login", e.loginBody("owner@a.test", "owner-pw-123", e.code(t, ownerSecret)), nil, ""); rec.Code != http.StatusOK {
		t.Errorf("login after unlock: %d, want 200", rec.Code)
	}
	vc, vcsrf := e.login(t, "viewer@a.test", "viewer-pw-123", viewerSecret)
	if rec := e.do("POST", "/api/v1/users/u-owner/unlock", "", vc, vcsrf); rec.Code != http.StatusForbidden {
		t.Errorf("a viewer must not unlock: %d, want 403", rec.Code)
	}
}

func TestTenAttemptsPerMinuteFromAnIPThenTooManyWithoutEvaluatingCredentials(t *testing.T) {
	e := newAuthEnv(t)
	for i := 0; i < IPAttempts; i++ {
		email := "nobody" + string(rune('a'+i)) + "@x.test" // distinct accounts, one IP
		if rec := e.do("POST", "/api/v1/auth/login", e.loginBody(email, "x", ""), nil, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d, want 401", i+1, rec.Code)
		}
	}
	before := e.store.lookups
	rec := e.do("POST", "/api/v1/auth/login", e.loginBody("owner@a.test", "owner-pw-123", e.code(t, ownerSecret)), nil, "")
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "too many attempts") {
		t.Errorf("11th attempt: %d %s, want 429 too many attempts", rec.Code, rec.Body)
	}
	if e.store.lookups != before {
		t.Error("credentials were evaluated although the IP is over the limit")
	}
	e.now = e.now.Add(IPWindow + time.Second)
	e.nextStep()
	if rec := e.do("POST", "/api/v1/auth/login", e.loginBody("owner@a.test", "owner-pw-123", e.code(t, ownerSecret)), nil, ""); rec.Code != http.StatusOK {
		t.Errorf("after the window: %d, want 200", rec.Code)
	}
}

func TestTOTPCodeWorksOnlyOnce(t *testing.T) {
	e := newAuthEnv(t)
	body := e.loginBody("owner@a.test", "owner-pw-123", e.code(t, ownerSecret))
	if rec := e.do("POST", "/api/v1/auth/login", body, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("first use: %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/auth/login", body, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("replayed code: %d, want 401", rec.Code)
	}
}

func TestDisableUserNeedsOwnerAndFreshTOTP(t *testing.T) {
	e := newAuthEnv(t)
	c, csrf := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)

	// The code consumed by the login cannot authorize the action (one use).
	reuse := `{"totp_code":"` + e.code(t, ownerSecret) + `"}`
	if rec := e.do("POST", "/api/v1/users/u-viewer/disable", reuse, c, csrf); rec.Code != http.StatusForbidden {
		t.Errorf("reused code: %d, want 403", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/users/u-viewer/disable", `{}`, c, csrf); rec.Code != http.StatusForbidden {
		t.Errorf("no code: %d, want 403", rec.Code)
	}
	if len(e.store.disabled) != 0 {
		t.Fatal("user disabled without re-authentication")
	}
	e.nextStep()
	fresh := `{"totp_code":"` + e.code(t, ownerSecret) + `"}`
	if rec := e.do("POST", "/api/v1/users/u-viewer/disable", fresh, c, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("fresh code: %d %s, want 204", rec.Code, rec.Body)
	}
	if len(e.store.disabled) != 1 || e.store.disabled[0] != "u-viewer" {
		t.Errorf("disabled = %v, want [u-viewer]", e.store.disabled)
	}
	if rec := e.do("POST", "/api/v1/users/u-missing/disable", fresh, c, csrf); rec.Code != http.StatusForbidden {
		t.Errorf("replay of the same fresh code: %d, want 403", rec.Code)
	}
}

func TestDisableUnknownUserIs404AndFiveBadStepUpCodesLock(t *testing.T) {
	e := newAuthEnv(t)
	c, csrf := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	e.nextStep()
	ok := `{"totp_code":"` + e.code(t, ownerSecret) + `"}`
	if rec := e.do("POST", "/api/v1/users/u-missing/disable", ok, c, csrf); rec.Code != http.StatusNotFound {
		t.Errorf("unknown user: %d, want 404", rec.Code)
	}
	for i := 0; i < MaxFailures; i++ {
		e.do("POST", "/api/v1/users/u-viewer/disable", `{"totp_code":"000000"}`, c, csrf)
	}
	if len(e.store.locks) != 1 {
		t.Errorf("bad step-up codes must count toward the lock: locks=%v", e.store.locks)
	}
}

func TestResetTOTPOfAnotherOwnerNeedsStepUpAndNotSelf(t *testing.T) {
	e := newAuthEnv(t)
	c, csrf := e.login(t, "owner@a.test", "owner-pw-123", ownerSecret)
	e.nextStep()
	code := `{"totp_code":"` + e.code(t, ownerSecret) + `"}`
	if rec := e.do("POST", "/api/v1/users/u-owner/reset-totp", code, c, csrf); rec.Code != http.StatusBadRequest {
		t.Errorf("self reset: %d, want 400", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/users/u-owner2/reset-totp", `{}`, c, csrf); rec.Code != http.StatusForbidden {
		t.Errorf("without step-up: %d, want 403", rec.Code)
	}
	e.nextStep()
	code = `{"totp_code":"` + e.code(t, ownerSecret) + `"}`
	if rec := e.do("POST", "/api/v1/users/u-owner2/reset-totp", code, c, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", rec.Code, rec.Body)
	}
	if len(e.store.resets) != 1 || e.store.resets[0] != "u-owner2" {
		t.Errorf("resets = %v, want [u-owner2]", e.store.resets)
	}
}
