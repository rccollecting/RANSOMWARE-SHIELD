package main

import (
	"database/sql"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"ransomware-shield/server/internal/adapters/pki"
	"ransomware-shield/server/internal/adapters/postgres"
	"ransomware-shield/server/internal/app"
	"ransomware-shield/server/internal/keyring"
)

// Enrollment attempt budgets: per client IP (like the login limit) and per token.
const (
	enrollIPAttempts    = app.IPAttempts
	enrollTokenAttempts = 5
)

// mountEnrollment registers the enrollment token endpoint and, when the
// issuing CA and SHIELD_AGENTS_URL are configured, the agent enroll endpoint.
// Without them only token creation is served and the agent endpoint is absent
// (404), never half configured.
func mountEnrollment(mux *http.ServeMux, auth *app.Auth, db *sql.DB, keys *keyring.Ring, proxies []netip.Prefix) {
	store := &postgres.EnrollmentStore{DB: db}
	en := &app.Enrollment{Auth: auth, Tokens: store, Now: time.Now}

	dir, agentsURL := os.Getenv("SHIELD_SECRETS_DIR"), os.Getenv("SHIELD_AGENTS_URL")
	if dir == "" || agentsURL == "" {
		slog.Warn("agent enrollment disabled: SHIELD_SECRETS_DIR and SHIELD_AGENTS_URL are required")
	} else if ca, root, err := pki.LoadIssuing(dir, keys); err != nil {
		slog.Error("agent enrollment disabled: cannot load the issuing CA", "err", err)
	} else {
		en.Enroll = &app.AgentEnroller{
			Store: store, CA: ca, Root: root, Keys: keys, Now: time.Now,
			AgentsURL: agentsURL, ServerIPs: splitList(os.Getenv("SHIELD_PUBLIC_IPS")),
			IPs:            app.NewIPLimiter(enrollIPAttempts, app.IPWindow, time.Now),
			Tokens:         app.NewIPLimiter(enrollTokenAttempts, app.IPWindow, time.Now),
			TrustedProxies: proxies,
		}
	}
	en.Routes(mux)
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
