//go:build integration

package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/domain"
	"ransomware-shield/server/internal/testutil"
)

const pw = "a-long-enough-password"

type stack struct {
	t     *testing.T
	st    *postgres.AuthStore
	mux   *http.ServeMux
	now   time.Time
	owner domain.Principal
	tid   string
}

type client struct {
	cookie *http.Cookie
	csrf   string
	secret string
}

func newStack(t *testing.T) *stack {
	t.Helper()
	owner, appdb := testutil.MigratedDB(t)
	_ = owner
	s := &stack{t: t, st: &postgres.AuthStore{DB: appdb}, now: time.Now().UTC(), mux: http.NewServeMux()}
	a := &app.Auth{
		Store: s.st, Now: func() time.Time { return s.now }, TTL: time.Hour, MasterKey: make([]byte, 32),
		IPs: app.NewIPLimiter(1000, time.Minute, func() time.Time { return s.now }), Issuer: "Shield",
	}
	a.Routes(s.mux)
	s.mux.Handle("POST /api/v1/hosts/{id}/protected", a.Authenticate(a.Require(domain.ActionMarkProtected)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))))

	ctx := context.Background()
	var err error
	if s.tid, err = s.st.CreateTenant(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	hash, err := app.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	oid, err := s.st.BootstrapOwner(ctx, s.tid, "owner@a.test", hash)
	if err != nil {
		t.Fatal(err)
	}
	s.owner = domain.Principal{UserID: oid, TenantID: s.tid, Role: domain.RoleOwner}
	return s
}

func (s *stack) addUser(email string, role domain.Role) string {
	s.t.Helper()
	hash, _ := app.HashPassword(pw)
	id, err := s.st.CreateUser(context.Background(), s.owner, email, hash, role, "")
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

func (s *stack) do(method, path, body string, c *client) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "203.0.113.9:1"
	if c != nil {
		req.AddCookie(c.cookie)
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	return rec
}

func (s *stack) login(email, totp string) (*client, *httptest.ResponseRecorder) {
	rec := s.do("POST", "/api/v1/auth/login", `{"email":"`+email+`","password":"`+pw+`","totp_code":"`+totp+`"}`, nil)
	if rec.Code != http.StatusOK {
		return nil, rec
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return &client{cookie: rec.Result().Cookies()[0], csrf: out.CSRF}, rec
}

// enrolled walks the first login: restricted session, enroll, confirm.
func (s *stack) enrolled(email string) *client {
	s.t.Helper()
	c, rec := s.login(email, "")
	if c == nil {
		s.t.Fatalf("first login %s: %d %s", email, rec.Code, rec.Body)
	}
	if r := s.do("POST", "/api/v1/hosts/h/protected", "", c); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "totp_enrollment_required") {
		s.t.Fatalf("%s: restricted session reached data: %d %s", email, r.Code, r.Body)
	}
	var enr struct{ Secret string }
	if err := json.Unmarshal(s.do("POST", "/api/v1/auth/totp/enroll", "", c).Body.Bytes(), &enr); err != nil || enr.Secret == "" {
		s.t.Fatalf("%s: enroll: %v", email, err)
	}
	c.secret = enr.Secret
	if r := s.do("POST", "/api/v1/auth/totp/confirm", `{"code":"`+s.code(c)+`"}`, c); r.Code != http.StatusNoContent {
		s.t.Fatalf("%s: confirm: %d %s", email, r.Code, r.Body)
	}
	return c
}

func (s *stack) code(c *client) string {
	code, err := app.TOTPCodeAt(c.secret, s.now)
	if err != nil {
		s.t.Fatal(err)
	}
	return code
}

func (s *stack) auditActions(tenant string) (out []string) {
	s.t.Helper()
	err := postgres.WithTenantTx(context.Background(), s.st.DB, tenant, func(tx *postgres.Tx) error {
		rows, err := tx.QueryContext(context.Background(), `SELECT action FROM audit_log ORDER BY seq`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

func count(actions []string, want string) (n int) {
	for _, a := range actions {
		if a == want {
			n++
		}
	}
	return n
}

func TestTOTPEnrollmentStepUpDisableAndNextRequestRejected(t *testing.T) {
	s := newStack(t)
	s.addUser("viewer@a.test", domain.RoleViewer)
	viewerID := ""
	if acct, err := s.st.LookupLogin(context.Background(), "viewer@a.test"); err == nil {
		viewerID = acct.UserID
	}

	oc := s.enrolled("owner@a.test")
	s.now = s.now.Add(30 * time.Second)
	vc := s.enrolled("viewer@a.test")

	if r := s.do("POST", "/api/v1/hosts/h/protected", "", vc); r.Code != http.StatusForbidden {
		t.Errorf("viewer marking protected: %d, want 403", r.Code)
	}
	if r := s.do("POST", "/api/v1/hosts/h/protected", "", oc); r.Code != http.StatusNoContent {
		t.Fatalf("owner marking protected: %d, want 204", r.Code)
	}

	// Step-up: the code used by enrollment is spent; a fresh one is needed.
	spent, _ := app.TOTPCodeAt(oc.secret, s.now.Add(-30*time.Second))
	if r := s.do("POST", "/api/v1/users/"+viewerID+"/disable", `{"totp_code":"`+spent+`"}`, oc); r.Code != http.StatusForbidden {
		t.Errorf("spent code: %d, want 403", r.Code)
	}
	s.now = s.now.Add(60 * time.Second)
	if r := s.do("POST", "/api/v1/users/"+viewerID+"/disable", `{"totp_code":"`+s.code(oc)+`"}`, oc); r.Code != http.StatusNoContent {
		t.Fatalf("disable with fresh code: %d %s", r.Code, r.Body)
	}
	if r := s.do("POST", "/api/v1/hosts/h/protected", "", vc); r.Code != http.StatusUnauthorized {
		t.Errorf("disabled viewer next request: %d, want 401", r.Code)
	}
	if got := s.auditActions(s.tid); count(got, "user.disable") != 1 || count(got, "user.totp_enroll") != 2 {
		t.Errorf("audit = %v, want 1 user.disable and 2 user.totp_enroll", got)
	}
}

func TestLockoutIsAuditedAndAnotherOwnerUnlocks(t *testing.T) {
	s := newStack(t)
	victimID := s.addUser("victim@a.test", domain.RoleViewer)
	s.addUser("owner2@a.test", domain.RoleOwner)
	s.now = s.now.Add(time.Second)
	victim := s.enrolled("victim@a.test")
	s.now = s.now.Add(30 * time.Second)
	owner2 := s.enrolled("owner2@a.test")

	for i := 0; i < 5; i++ {
		rec := s.do("POST", "/api/v1/auth/login", `{"email":"victim@a.test","password":"bad","totp_code":""}`, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("bad password %d: %d", i+1, rec.Code)
		}
	}
	s.now = s.now.Add(30 * time.Second)
	if c, rec := s.login("victim@a.test", s.code(victim)); c != nil {
		t.Fatalf("locked account logged in: %d", rec.Code)
	}
	if got := s.auditActions(s.tid); count(got, "account.locked") != 1 {
		t.Errorf("audit = %v, want exactly one account.locked", got)
	}

	if r := s.do("POST", "/api/v1/users/"+victimID+"/unlock", "", owner2); r.Code != http.StatusNoContent {
		t.Fatalf("unlock: %d %s", r.Code, r.Body)
	}
	s.now = s.now.Add(30 * time.Second)
	if c, rec := s.login("victim@a.test", s.code(victim)); c == nil {
		t.Errorf("login after unlock: %d %s", rec.Code, rec.Body)
	}
	if got := s.auditActions(s.tid); count(got, "user.unlock") != 1 {
		t.Errorf("audit = %v, want one user.unlock", got)
	}
}

func TestOwnerResetsAnotherOwnersTOTPAndTheirSessionsDie(t *testing.T) {
	s := newStack(t)
	o2ID := s.addUser("owner2@a.test", domain.RoleOwner)
	oc := s.enrolled("owner@a.test")
	s.now = s.now.Add(30 * time.Second)
	o2 := s.enrolled("owner2@a.test")

	s.now = s.now.Add(30 * time.Second)
	if r := s.do("POST", "/api/v1/users/"+o2ID+"/reset-totp", `{"totp_code":"`+s.code(oc)+`"}`, oc); r.Code != http.StatusNoContent {
		t.Fatalf("reset: %d %s", r.Code, r.Body)
	}
	if r := s.do("POST", "/api/v1/hosts/h/protected", "", o2); r.Code != http.StatusUnauthorized {
		t.Errorf("session of the reset user: %d, want 401", r.Code)
	}
	c, rec := s.login("owner2@a.test", "")
	if c == nil || !strings.Contains(rec.Body.String(), `"totp_enrollment_required":true`) {
		t.Fatalf("after reset the next login must enroll again: %d %s", rec.Code, rec.Body)
	}
	if got := s.auditActions(s.tid); count(got, "user.totp_reset") != 1 {
		t.Errorf("audit = %v, want one user.totp_reset", got)
	}
}
