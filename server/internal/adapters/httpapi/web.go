package httpapi

import (
	"context"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// Nombres de cookies. En producción llevan el prefijo __Host- (Secure, sin
// Domain, Path=/); en dev van sin Secure para servir por http://localhost.
func (s *Server) sessionCookie() string {
	if s.opts.Dev {
		return "shield_session"
	}
	return "__Host-shield_session"
}

func (s *Server) preauthCookie() string {
	if s.opts.Dev {
		return "shield_preauth"
	}
	return "__Host-shield_preauth"
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, expires time.Time) {
	c := &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: !s.opts.Dev, SameSite: http.SameSiteStrictMode}
	if value == "" {
		c.MaxAge = -1
		c.Expires = time.Unix(1, 0)
	} else {
		c.Expires = expires
		c.MaxAge = int(time.Until(expires).Seconds())
		if c.MaxAge < 1 {
			c.MaxAge = 1
		}
	}
	http.SetCookie(w, c)
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// AppHandler es el handler del listener web/app (SHIELD_API_LISTEN).
func (s *Server) AppHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /api/v1/healthz", s.healthz)

	// Pre-sesión (sin CSRF).
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST /api/v1/auth/totp", s.loginTOTP)
	mux.HandleFunc("GET /api/v1/auth/totp/enroll", s.totpEnrollStart)
	mux.HandleFunc("POST /api/v1/auth/totp/enroll", s.totpEnrollConfirm)
	mux.HandleFunc("POST /api/v1/agent/enroll", s.agentEnroll)

	// Con sesión.
	mux.Handle("GET /api/v1/auth/me", s.authed(s.me))
	mux.Handle("POST /api/v1/auth/logout", s.authed(s.logout))
	mux.Handle("GET /api/v1/dashboard", s.authed(s.dashboard))
	mux.Handle("GET /api/v1/hosts", s.authed(s.listHosts))
	mux.Handle("GET /api/v1/hosts/{id}", s.authed(s.getHost))
	mux.Handle("PATCH /api/v1/hosts/{id}", s.authed(s.patchHost))
	mux.Handle("GET /api/v1/hosts/{id}/timeline", s.authed(s.hostTimeline))
	mux.Handle("GET /api/v1/incidents", s.authed(s.listIncidents))
	mux.Handle("GET /api/v1/incidents/{id}", s.authed(s.getIncident))
	mux.Handle("POST /api/v1/incidents/{id}/status", s.authed(s.incidentStatus))
	mux.Handle("POST /api/v1/incidents/{id}/comments", s.authed(s.incidentComment))
	mux.Handle("GET /api/v1/alerts", s.authed(s.listAlerts))
	mux.Handle("POST /api/v1/alerts/{id}/ack", s.authed(s.ackAlert))
	mux.Handle("GET /api/v1/policy", s.authed(s.getPolicy))
	mux.Handle("PUT /api/v1/policy", s.authed(s.putPolicy))
	mux.Handle("GET /api/v1/allowlist", s.authed(s.listAllowlist))
	mux.Handle("POST /api/v1/allowlist", s.authed(s.addAllowlist))
	mux.Handle("DELETE /api/v1/allowlist/{id}", s.authed(s.deleteAllowlist))
	mux.Handle("GET /api/v1/enrollment-tokens", s.authed(s.listTokens))
	mux.Handle("POST /api/v1/enrollment-tokens", s.authed(s.createTokens))
	mux.Handle("GET /api/v1/users", s.authed(s.listUsers))
	mux.Handle("POST /api/v1/users", s.authed(s.createUser))
	mux.Handle("PATCH /api/v1/users/{id}", s.authed(s.patchUser))
	mux.Handle("POST /api/v1/users/{id}/unlock", s.authed(s.unlockUser))
	mux.Handle("POST /api/v1/users/{id}/reset-totp", s.authed(s.resetUserTOTP))
	mux.Handle("GET /api/v1/audit", s.authed(s.listAudit))
	mux.Handle("GET /api/v1/admin/tenants", s.authed(s.listTenants))
	mux.Handle("POST /api/v1/admin/tenants", s.authed(s.createTenant))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, shieldv1.ErrorBody{Error: "ruta inexistente", Code: string(domain.CodeNotFound)})
	})
	return s.wrap("app", mux)
}

// ---------- sesión ----------

type session struct {
	actor app.Actor
	user  domain.User
	token string
}

type authedFunc func(w http.ResponseWriter, r *http.Request, ss session)

// authed exige sesión completa y, en mutaciones, el token CSRF.
func (s *Server) authed(h authedFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := cookieValue(r, s.sessionCookie())
		if tok == "" {
			s.writeErr(w, r, &domain.Error{Code: domain.CodeUnauthorized, Message: "sin sesión"}, ctxSession)
			return
		}
		a, u, err := s.svc.Authenticate(r.Context(), tok, s.clientIP(r))
		if err != nil {
			if e, ok := domain.AsError(err); ok && e.Code == domain.CodeUnauthorized {
				s.setCookie(w, s.sessionCookie(), "", time.Time{})
			}
			s.writeErr(w, r, err, ctxSession)
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if !app.CheckCSRF(tok, r.Header.Get("X-CSRF-Token")) {
				s.writeErr(w, r, &domain.Error{Code: domain.CodeCSRF, Message: "falta o es inválido el header X-CSRF-Token"}, ctxSession)
				return
			}
		}
		h(w, r, session{actor: a, user: u, token: tok})
	})
}

func totpHeader(r *http.Request) string { return strings.TrimSpace(r.Header.Get("X-TOTP-Code")) }

// ---------- auth ----------

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	res, err := s.svc.Login(r.Context(), req.Email, req.Password, s.clientIP(r), r.UserAgent())
	if err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	s.setCookie(w, s.preauthCookie(), res.PreToken, res.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]string{"next": res.Next})
}

func (s *Server) finishSession(w http.ResponseWriter, res app.SessionResult) {
	s.setCookie(w, s.preauthCookie(), "", time.Time{})
	s.setCookie(w, s.sessionCookie(), res.Token, res.ExpiresAt)
	writeJSON(w, http.StatusOK, meView{User: toUser(res.User, res.Actor.TenantName, time.Now()), CSRFToken: app.CSRFToken(res.Token)})
}

func (s *Server) loginTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	res, err := s.svc.VerifyLoginTOTP(r.Context(), cookieValue(r, s.preauthCookie()), req.Code, s.clientIP(r), r.UserAgent())
	if err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	s.finishSession(w, res)
}

func (s *Server) totpEnrollStart(w http.ResponseWriter, r *http.Request) {
	res, err := s.svc.StartTOTPEnroll(r.Context(), cookieValue(r, s.preauthCookie()))
	if err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"secret": res.Secret, "otpauth_url": res.OTPAuthURL})
}

func (s *Server) totpEnrollConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	res, err := s.svc.ConfirmTOTPEnroll(r.Context(), cookieValue(r, s.preauthCookie()), req.Code, s.clientIP(r), r.UserAgent())
	if err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	s.finishSession(w, res)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, ss session) {
	writeJSON(w, http.StatusOK, meView{User: toUser(ss.user, ss.actor.TenantName, time.Now()), CSRFToken: app.CSRFToken(ss.token)})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, ss session) {
	if err := s.svc.Logout(r.Context(), ss.actor); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	s.setCookie(w, s.sessionCookie(), "", time.Time{})
	w.WriteHeader(http.StatusNoContent)
}

// ---------- tablero y hosts ----------

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request, ss session) {
	d, err := s.svc.Dashboard(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, dashboardView{HostsTotal: d.HostsTotal, HostsOnline: d.HostsOnline, HostsByLevel: d.HostsByLevel,
		IncidentsOpen: d.IncidentsOpen, AlertsOpen: d.AlertsOpen, PolicyVersion: d.PolicyVersion})
}

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request, ss session) {
	hs, err := s.svc.ListHosts(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	out := make([]hostView, 0, len(hs))
	for _, h := range hs {
		out = append(out, toHost(h))
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (s *Server) getHost(w http.ResponseWriter, r *http.Request, ss session) {
	h, err := s.svc.GetHost(r.Context(), ss.actor, r.PathValue("id"))
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, toHost(h))
}

func (s *Server) patchHost(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Protected *bool `json:"protected"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	if req.Protected == nil {
		s.writeErr(w, r, domain.Errf(domain.CodeValidation, "protected es obligatorio"), ctxSession)
		return
	}
	if _, err := s.svc.SetProtected(r.Context(), ss.actor, totpHeader(r), r.PathValue("id"), *req.Protected); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	h, err := s.svc.GetHost(r.Context(), ss.actor, r.PathValue("id"))
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, toHost(h))
}

func (s *Server) hostTimeline(w http.ResponseWriter, r *http.Request, ss session) {
	hours := 24
	if v := r.URL.Query().Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			s.writeErr(w, r, domain.Errf(domain.CodeValidation, "hours inválido"), ctxSession)
			return
		}
		hours = n
	}
	tl, err := s.svc.HostTimeline(r.Context(), ss.actor, r.PathValue("id"), hours)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"signals": toSignals(tl.Signals), "decisions": toDecisions(tl.Decisions)})
}

// ---------- incidentes y alertas ----------

func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request, ss session) {
	q := r.URL.Query()
	incs, err := s.svc.ListIncidents(r.Context(), ss.actor, q.Get("status"), q.Get("host_id"))
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	out := make([]incidentView, 0, len(incs))
	for _, i := range incs {
		out = append(out, toIncident(i))
	}
	writeJSON(w, http.StatusOK, map[string]any{"incidents": out})
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request, ss session) {
	d, err := s.svc.GetIncident(r.Context(), ss.actor, r.PathValue("id"))
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	evs := make([]incidentEventView, 0, len(d.Events))
	for _, e := range d.Events {
		evs = append(evs, toIncidentEvent(e))
	}
	writeJSON(w, http.StatusOK, incidentDetailView{Incident: toIncident(d.Incident), Events: evs,
		Decisions: toDecisions(d.Decisions), Signals: toSignals(d.Signals)})
}

func (s *Server) incidentStatus(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	res, err := s.svc.ChangeIncidentStatus(r.Context(), ss.actor, r.PathValue("id"), domain.IncidentStatus(req.Status), req.Note)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, toIncident(res.Incident))
}

func (s *Server) incidentComment(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	ev, err := s.svc.AddComment(r.Context(), ss.actor, r.PathValue("id"), req.Text)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusCreated, toIncidentEvent(ev))
}

func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request, ss session) {
	as, err := s.svc.ListAlerts(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	out := make([]alertView, 0, len(as))
	for _, a := range as {
		out = append(out, toAlert(a))
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": out})
}

func (s *Server) ackAlert(w http.ResponseWriter, r *http.Request, ss session) {
	if err := s.svc.AckAlert(r.Context(), ss.actor, r.PathValue("id")); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- política y allowlist ----------

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request, ss session) {
	p, err := s.svc.GetPolicy(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, toPolicyInfo(p))
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Body *shieldv1.Policy `json:"body"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	if req.Body == nil {
		s.writeErr(w, r, domain.Errf(domain.CodeValidation, "body es obligatorio"), ctxSession)
		return
	}
	// body.version se ignora: el servidor asigna N+1.
	p, err := s.svc.PutPolicy(r.Context(), ss.actor, totpHeader(r), *req.Body)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, toPolicyInfo(p))
}

func (s *Server) listAllowlist(w http.ResponseWriter, r *http.Request, ss session) {
	es, err := s.svc.ListAllowlist(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	out := make([]shieldv1.AllowlistEntry, 0, len(es))
	for _, e := range es {
		out = append(out, toAllowlist(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out})
}

func (s *Server) addAllowlist(w http.ResponseWriter, r *http.Request, ss session) {
	var req shieldv1.AllowlistEntry
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	req.ID = "" // lo asigna el servidor
	// Extensión: ?incident_id=<id> permite a un analyst agregar desde un
	// incidente marcado como falso positivo.
	rec, err := s.svc.AddAllowlist(r.Context(), ss.actor, totpHeader(r), req, r.URL.Query().Get("incident_id"))
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusCreated, toAllowlist(rec))
}

func (s *Server) deleteAllowlist(w http.ResponseWriter, r *http.Request, ss session) {
	if err := s.svc.DeleteAllowlist(r.Context(), ss.actor, totpHeader(r), r.PathValue("id")); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- tokens de enrolamiento ----------

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, ss session) {
	ts, err := s.svc.ListEnrollmentTokens(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	out := make([]tokenView, 0, len(ts))
	for _, t := range ts {
		out = append(out, toToken(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

func (s *Server) createTokens(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Count    int    `json:"count"`
		TTLHours int    `json:"ttl_hours"`
		Label    string `json:"label"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	toks, err := s.svc.CreateEnrollmentTokens(r.Context(), ss.actor, totpHeader(r), req.Count, req.TTLHours, req.Label)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	type tok struct {
		ID        string    `json:"id"`
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	out := make([]tok, 0, len(toks))
	var sb strings.Builder
	cw := csv.NewWriter(&sb)
	_ = cw.Write([]string{"id", "token", "expires_at", "label"})
	for _, t := range toks {
		out = append(out, tok{ID: t.ID, Token: t.Token, ExpiresAt: t.ExpiresAt})
		_ = cw.Write([]string{t.ID, t.Token, t.ExpiresAt.UTC().Format(time.RFC3339), csvSafe(req.Label)})
	}
	cw.Flush()
	writeJSON(w, http.StatusCreated, map[string]any{"tokens": out, "csv": sb.String()})
}

// csvSafe neutraliza inyección de fórmulas al abrir el CSV en una planilla.
func csvSafe(s string) string {
	s = strings.TrimSpace(s)
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// ---------- usuarios ----------

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, ss session) {
	us, err := s.svc.ListUsers(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	now := time.Now()
	out := make([]userView, 0, len(us))
	for _, u := range us {
		out = append(out, toUser(u, ss.actor.TenantName, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Email    string      `json:"email"`
		Role     domain.Role `json:"role"`
		Password string      `json:"password"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	u, err := s.svc.CreateUser(r.Context(), ss.actor, totpHeader(r), req.Email, req.Role, req.Password)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusCreated, toUser(u, ss.actor.TenantName, time.Now()))
}

func (s *Server) patchUser(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Role     *domain.Role `json:"role"`
		Disabled *bool        `json:"disabled"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	u, err := s.svc.UpdateUser(r.Context(), ss.actor, totpHeader(r), r.PathValue("id"), req.Role, req.Disabled)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusOK, toUser(u, ss.actor.TenantName, time.Now()))
}

func (s *Server) unlockUser(w http.ResponseWriter, r *http.Request, ss session) {
	if err := s.svc.UnlockUser(r.Context(), ss.actor, r.PathValue("id")); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) resetUserTOTP(w http.ResponseWriter, r *http.Request, ss session) {
	if err := s.svc.ResetUserTOTP(r.Context(), ss.actor, totpHeader(r), r.PathValue("id")); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- auditoría y tenants ----------

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, ss session) {
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			s.writeErr(w, r, domain.Errf(domain.CodeValidation, "limit debe estar entre 1 y 1000"), ctxSession)
			return
		}
		limit = n
	}
	av, err := s.svc.ListAudit(r.Context(), ss.actor, limit)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	out := make([]auditView, 0, len(av.Entries))
	for _, e := range av.Entries {
		out = append(out, toAudit(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out, "chain_ok": av.ChainOK})
}

func (s *Server) listTenants(w http.ResponseWriter, r *http.Request, ss session) {
	ts, err := s.svc.ListTenants(r.Context(), ss.actor)
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	out := make([]tenantView, 0, len(ts))
	for _, t := range ts {
		out = append(out, toTenant(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenants": out})
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request, ss session) {
	var req struct {
		Name          string `json:"name"`
		OwnerEmail    string `json:"owner_email"`
		OwnerPassword string `json:"owner_password"`
	}
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	t, err := s.svc.CreateTenantWeb(r.Context(), ss.actor, totpHeader(r),
		app.NewTenantInput{Name: req.Name, OwnerEmail: req.OwnerEmail, OwnerPassword: req.OwnerPassword})
	if err != nil {
		s.writeErr(w, r, err, ctxSession)
		return
	}
	writeJSON(w, http.StatusCreated, toTenant(t))
}

// ---------- enrolamiento ----------

func (s *Server) agentEnroll(w http.ResponseWriter, r *http.Request) {
	var req shieldv1.EnrollRequest
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxLogin)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := s.svc.Enroll(ctx, req, s.clientIP(r))
	if err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	writeJSON(w, http.StatusCreated, res)
}
