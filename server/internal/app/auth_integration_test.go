//go:build integration

package app_test

import (
	"context"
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

func TestDeactivatedUserIsRejectedOnTheNextRequestAndViewerCannotMarkProtected(t *testing.T) {
	_, appdb := testutil.MigratedDB(t)
	ctx := context.Background()
	st := &postgres.AuthStore{DB: appdb}

	tenant, err := st.CreateTenant(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	pw := "a-long-enough-password"
	hash, err := app.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	ownerID, err := st.BootstrapOwner(ctx, tenant, "owner@a.test", hash)
	if err != nil {
		t.Fatal(err)
	}
	owner := domain.Principal{UserID: ownerID, TenantID: tenant, Role: domain.RoleOwner}
	if _, err := st.CreateUser(ctx, owner, "viewer@a.test", hash, domain.RoleViewer, ""); err != nil {
		t.Fatal(err)
	}

	a := &app.Auth{Store: st, Now: time.Now, TTL: time.Hour}
	mux := http.NewServeMux()
	a.Routes(mux)
	mux.Handle("POST /api/v1/hosts/{id}/protected", a.Authenticate(a.Require(domain.ActionMarkProtected)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))))

	login := func(email string) (*http.Cookie, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/auth/login",
			strings.NewReader(`{"email":"`+email+`","password":"`+pw+`"}`)))
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s: %d %s", email, rec.Code, rec.Body)
		}
		body := rec.Body.String()
		i := strings.Index(body, `"csrf_token":"`) + len(`"csrf_token":"`)
		csrf := body[i : i+strings.Index(body[i:], `"`)]
		return rec.Result().Cookies()[0], csrf
	}
	mark := func(c *http.Cookie, csrf string) int {
		req := httptest.NewRequest("POST", "/api/v1/hosts/h1/protected", nil)
		req.AddCookie(c)
		req.Header.Set("X-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code
	}

	vc, vcsrf := login("viewer@a.test")
	if code := mark(vc, vcsrf); code != http.StatusForbidden {
		t.Errorf("viewer marking protected: %d, want 403", code)
	}
	oc, ocsrf := login("owner@a.test")
	if code := mark(oc, ocsrf); code != http.StatusNoContent {
		t.Fatalf("owner marking protected: %d, want 204", code)
	}

	if err := st.SetUserDisabled(ctx, owner, ownerID, true, ""); err != nil {
		t.Fatal(err)
	}
	if code := mark(oc, ocsrf); code != http.StatusUnauthorized {
		t.Errorf("disabled owner next request: %d, want 401", code)
	}
}
