package app

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ransomware-shield/server/internal/domain"
)

type fakeTokenStore struct {
	calls   int
	hashes  [][]byte
	expires time.Time
	actor   domain.Principal
}

func (f *fakeTokenStore) CreateEnrollmentTokens(_ context.Context, p domain.Principal, hashes [][]byte, expires time.Time, _ string) error {
	f.calls++
	f.hashes, f.expires, f.actor = hashes, expires, p
	return nil
}

type tokenEnv struct {
	e      *authEnv
	tokens *fakeTokenStore
	srv    http.Handler
}

func newTokenEnv(t *testing.T) *tokenEnv {
	t.Helper()
	e := newAuthEnv(t)
	tk := &fakeTokenStore{}
	mux := http.NewServeMux()
	(&Enrollment{Auth: e.auth, Tokens: tk, Now: e.auth.Now}).Routes(mux)
	for role, name := range map[domain.Role]string{
		domain.RoleOwner: "owner", domain.RoleAnalyst: "analyst", domain.RoleApprover: "approver", domain.RoleViewer: "viewer",
	} {
		e.store.sessions[hex.EncodeToString(hashToken("tok-"+name))] = domain.Session{
			ID: "s-" + name, UserID: "u-" + name, TenantID: "t-a", Role: role, CSRFToken: "csrf-" + name, ExpiresAt: e.now.Add(time.Hour),
		}
		e.store.accounts[name+"@x.test"] = &domain.Account{UserID: "u-" + name}
	}
	return &tokenEnv{e: e, tokens: tk, srv: mux}
}

func (te *tokenEnv) post(role, body string, withCSRF bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/api/v1/enrollment-tokens", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.7:4444"
	if role != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: "tok-" + role})
		if withCSRF {
			req.Header.Set("X-CSRF-Token", "csrf-"+role)
		}
	}
	rec := httptest.NewRecorder()
	te.srv.ServeHTTP(rec, req)
	return rec
}

func TestCreateTokensRoleMatrixAndCSRF(t *testing.T) {
	te := newTokenEnv(t)
	for role, want := range map[string]int{"owner": 201, "analyst": 201, "approver": 403, "viewer": 403} {
		if rec := te.post(role, "", true); rec.Code != want {
			t.Errorf("%s: status %d, want %d", role, rec.Code, want)
		}
	}
	if rec := te.post("", "", false); rec.Code != 401 {
		t.Errorf("anonymous: status %d, want 401", rec.Code)
	}
	before := te.tokens.calls
	if rec := te.post("owner", "", false); rec.Code != 403 || te.tokens.calls != before {
		t.Errorf("missing CSRF: status %d, calls %d->%d; want 403 and no token", rec.Code, before, te.tokens.calls)
	}
}

func TestCreateTokenStoresOnlyTheHashWithA72HourTTL(t *testing.T) {
	te := newTokenEnv(t)
	rec := te.post("owner", "", true)
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Token) < 43 { // 32 random bytes in base64url
		t.Errorf("token has %d chars, want at least 256 bits", len(out.Token))
	}
	if len(te.tokens.hashes) != 1 || !bytes.Equal(te.tokens.hashes[0], hashToken(out.Token)) {
		t.Error("the store must receive sha256(token) only")
	}
	if want := te.e.now.Add(72 * time.Hour); !te.tokens.expires.Equal(want) || !out.ExpiresAt.Equal(want) {
		t.Errorf("expires %v / %v, want %v", te.tokens.expires, out.ExpiresAt, want)
	}
	if te.tokens.actor.UserID != "u-owner" || te.tokens.actor.TenantID != "t-a" {
		t.Errorf("actor = %+v", te.tokens.actor)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("a token response must not be cached")
	}
}

func TestCreateTokenBatchAnswersCSV(t *testing.T) {
	te := newTokenEnv(t)
	rec := te.post("analyst", `{"count":3}`, true)
	if rec.Code != 201 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("status %d type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	rows, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil || len(rows) != 4 || rows[0][0] != "token" || rows[0][1] != "expires_at" {
		t.Fatalf("csv = %v (%v)", rows, err)
	}
	seen := map[string]bool{}
	for i, r := range rows[1:] {
		if seen[r[0]] || !bytes.Equal(te.tokens.hashes[i], hashToken(r[0])) {
			t.Errorf("row %d: duplicate token or hash mismatch", i)
		}
		seen[r[0]] = true
	}
}

func TestCreateTokenRejectsBadCounts(t *testing.T) {
	te := newTokenEnv(t)
	for _, body := range []string{`{"count":0}`, `{"count":-1}`, `{"count":101}`, `{"count":"x"}`} {
		if rec := te.post("owner", body, true); rec.Code != 400 {
			t.Errorf("%s: status %d, want 400", body, rec.Code)
		}
	}
	if te.tokens.calls != 0 {
		t.Error("no token may be created for a bad request")
	}
}
