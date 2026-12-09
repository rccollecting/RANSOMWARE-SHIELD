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
)

// fakeStore is an in-memory Store.
type fakeStore struct {
	accounts map[string]domain.Account // by email
	sessions map[string]domain.Session // by hex(token hash)
	created  []string
}

func (f *fakeStore) LookupLogin(_ context.Context, email string) (domain.Account, error) {
	if a, ok := f.accounts[email]; ok {
		return a, nil
	}
	return domain.Account{}, domain.ErrNotFound
}

func (f *fakeStore) CreateSession(_ context.Context, a domain.Account, h []byte, csrf string, exp time.Time, _ bool) error {
	f.sessions[hex.EncodeToString(h)] = domain.Session{
		ID: "s-" + a.UserID, UserID: a.UserID, TenantID: a.TenantID, Role: a.Role, CSRFToken: csrf, ExpiresAt: exp,
	}
	return nil
}

func (f *fakeStore) LookupSession(_ context.Context, h []byte, now time.Time) (domain.Session, error) {
	s, ok := f.sessions[hex.EncodeToString(h)]
	if !ok || !now.Before(s.ExpiresAt) {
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

type authEnv struct {
	srv   http.Handler
	store *fakeStore
	now   time.Time
}

func newEnv(t *testing.T) *authEnv {
	t.Helper()
	hash := func(pw string) string {
		h, err := HashPassword(pw)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	e := &authEnv{now: time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)}
	e.store = &fakeStore{
		accounts: map[string]domain.Account{
			"owner@a.test":  {UserID: "u-owner", TenantID: "t-a", PasswordHash: hash("owner-pw-123"), Role: domain.RoleOwner},
			"viewer@a.test": {UserID: "u-viewer", TenantID: "t-a", PasswordHash: hash("viewer-pw-123"), Role: domain.RoleViewer},
			"off@a.test":    {UserID: "u-off", TenantID: "t-a", PasswordHash: hash("off-pw-123"), Role: domain.RoleOwner, Disabled: true},
		},
		sessions: map[string]domain.Session{},
	}
	a := &Auth{Store: e.store, Now: func() time.Time { return e.now }, TTL: time.Hour}
	mux := http.NewServeMux()
	a.Routes(mux)
	mux.Handle("POST /api/v1/hosts/{id}/protected", a.Authenticate(a.Require(domain.ActionMarkProtected)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))))
	e.srv = mux
	return e
}

func (e *authEnv) do(method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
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

// login returns the session cookie and CSRF token.
func (e *authEnv) login(t *testing.T, email, pw string) (*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"email": email, "password": pw})
	rec := e.do("POST", "/api/v1/auth/login", string(body), nil, "")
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

func TestLoginSetsHardenedHostCookie(t *testing.T) {
	e := newEnv(t)
	c, _ := e.login(t, "owner@a.test", "owner-pw-123")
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
	e := newEnv(t)
	var bodies []string
	for _, c := range [][2]string{{"owner@a.test", "wrong"}, {"nobody@a.test", "owner-pw-123"}, {"off@a.test", "off-pw-123"}} {
		body, _ := json.Marshal(map[string]string{"email": c[0], "password": c[1]})
		rec := e.do("POST", "/api/v1/auth/login", string(body), nil, "")
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%v: status %d, want 401", c, rec.Code)
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Errorf("%v: cookie set on failed login", c)
		}
		bodies = append(bodies, rec.Body.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Errorf("failure bodies differ: %q", bodies)
	}
}

func TestViewerGets403OnMarkProtectedAndOwnerPasses(t *testing.T) {
	e := newEnv(t)
	vc, vcsrf := e.login(t, "viewer@a.test", "viewer-pw-123")
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", vc, vcsrf); rec.Code != http.StatusForbidden {
		t.Errorf("viewer: status %d, want 403", rec.Code)
	}
	oc, ocsrf := e.login(t, "owner@a.test", "owner-pw-123")
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", oc, ocsrf); rec.Code != http.StatusNoContent {
		t.Errorf("owner: status %d, want 204", rec.Code)
	}
}

func TestMiddlewareRejectsMissingExpiredAndCSRFless(t *testing.T) {
	e := newEnv(t)
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", nil, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no cookie: %d, want 401", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", &http.Cookie{Name: SessionCookie, Value: "forged"}, "x"); rec.Code != http.StatusUnauthorized {
		t.Errorf("forged cookie: %d, want 401", rec.Code)
	}
	c, csrf := e.login(t, "owner@a.test", "owner-pw-123")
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
	e := newEnv(t)
	c, csrf := e.login(t, "owner@a.test", "owner-pw-123")
	if rec := e.do("POST", "/api/v1/auth/logout", "", c, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	if rec := e.do("POST", "/api/v1/hosts/h1/protected", "", c, csrf); rec.Code != http.StatusUnauthorized {
		t.Errorf("after logout: %d, want 401", rec.Code)
	}
}

func TestCreateUserNeedsManageUsersAndValidInput(t *testing.T) {
	e := newEnv(t)
	body := `{"email":"new@a.test","password":"a-long-enough-pw","role":"viewer"}`

	vc, vcsrf := e.login(t, "viewer@a.test", "viewer-pw-123")
	if rec := e.do("POST", "/api/v1/users", body, vc, vcsrf); rec.Code != http.StatusForbidden {
		t.Errorf("viewer creating user: %d, want 403", rec.Code)
	}
	oc, ocsrf := e.login(t, "owner@a.test", "owner-pw-123")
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
