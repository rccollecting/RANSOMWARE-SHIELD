//go:build integration

package integration

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// TestEnrollHeartbeatEventsIncident recorre el flujo completo de la Entrega 1
// por HTTP: login con TOTP, tokens, enrolamiento, heartbeat, eventos,
// incidente en sombra, alertas, allowlist desde falso positivo, política
// firmada, protegido, renovación de certificado, worker y auditoría.
func TestEnrollHeartbeatEventsIncident(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	suffix := randHex(3)
	ownerEmail := "owner@acme-" + suffix + ".test"
	tn := newTenant(t, e.svc, "Acme "+suffix, ownerEmail)

	owner := e.web(t)
	owner.login(ownerEmail, "contraseña-de-prueba-1")

	if r := owner.do("GET", "/auth/me", nil); r.status != 200 || !strings.Contains(string(r.body), `"role":"owner"`) {
		t.Fatalf("me: %d %s", r.status, r.body)
	}
	var dash struct {
		HostsByLevel map[string]int `json:"hosts_by_level"`
	}
	owner.do("GET", "/dashboard", nil).json(t, &dash)
	if len(dash.HostsByLevel) != 4 {
		t.Fatalf("hosts_by_level debe tener las cuatro claves: %v", dash.HostsByLevel)
	}

	// ---- tokens: CSRF y re-autenticación ----
	tokBody := map[string]any{"count": 2, "ttl_hours": 24, "label": "oficina"}
	if r := send(t, owner.c, "POST", e.app.URL+"/api/v1/enrollment-tokens", tokBody, map[string]string{"X-TOTP-Code": owner.totp()}); r.status != 403 || r.code(t) != "csrf" {
		t.Fatalf("sin CSRF: %d %s", r.status, r.body)
	}
	if r := owner.do("POST", "/enrollment-tokens", tokBody); r.status != 403 || r.code(t) != "totp_required" {
		t.Fatalf("sin TOTP: %d %s", r.status, r.body)
	}
	if r := send(t, owner.c, "POST", e.app.URL+"/api/v1/enrollment-tokens", tokBody, map[string]string{"X-CSRF-Token": owner.csrf, "X-TOTP-Code": "000000"}); r.status != 403 || r.code(t) != "totp_invalid" {
		t.Fatalf("TOTP incorrecto: %d %s", r.status, r.body)
	}
	r := owner.sensitive("POST", "/enrollment-tokens", tokBody)
	if r.status != 201 {
		t.Fatalf("tokens: %d %s", r.status, r.body)
	}
	var toks struct {
		Tokens []struct{ ID, Token string } `json:"tokens"`
		CSV    string                       `json:"csv"`
	}
	r.json(t, &toks)
	if len(toks.Tokens) != 2 || !strings.HasPrefix(toks.CSV, "id,token,expires_at,label") {
		t.Fatalf("tokens: %s", r.body)
	}
	if r := owner.do("GET", "/enrollment-tokens", nil); strings.Contains(string(r.body), toks.Tokens[0].Token) {
		t.Fatal("el listado de tokens no puede devolver los valores")
	}

	// ---- enrolamiento ----
	key, csrPEM := newCSR(t)
	enrollReq := map[string]string{"token": toks.Tokens[0].Token, "csr_pem": csrPEM, "hostname": "PC-01",
		"os_version": "Windows 11 23H2", "agent_version": "1.0.0", "machine_id": "m-1"}
	r = send(t, owner.c, "POST", e.app.URL+"/api/v1/agent/enroll", enrollReq, nil)
	if r.status != 201 {
		t.Fatalf("enroll: %d %s", r.status, r.body)
	}
	var er shieldv1.EnrollResponse
	r.json(t, &er)
	if er.TenantID != tn.ID || er.AgentID == "" || len(er.TenantKeys) != 1 || er.BreakglassSecret == "" || er.HeartbeatSeconds != 15 ||
		er.AgentsURL != "https://agents.test" || len(er.ServerIPs) != 1 || !strings.Contains(er.CAChainPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("respuesta de enrolamiento incompleta: %+v", er)
	}
	if r := send(t, owner.c, "POST", e.app.URL+"/api/v1/agent/enroll", enrollReq, nil); r.status != 401 {
		t.Fatalf("token reusado: %d %s", r.status, r.body)
	}
	ag := &agent{t: t, e: e, key: key, certDER: certDER(t, er.CertPEM), id: er.AgentID}
	pub, _ := base64.StdEncoding.DecodeString(er.TenantKeys[0].PublicKey)
	keys := map[string]ed25519.PublicKey{er.TenantKeys[0].KID: ed25519.PublicKey(pub)}
	p1, err := shieldv1.VerifyEnvelope(er.Policy, shieldv1.VerifyOptions{Keys: keys, TenantID: tn.ID, AgentID: ag.id, Now: e.clk.Now()})
	if err != nil || p1.Seq != 1 {
		t.Fatalf("la política v1 del enrolamiento no verifica: %v", err)
	}

	// ---- heartbeat ----
	r = ag.do("POST", "/v1/agent/heartbeat", heartbeatBody("none", 0))
	var hb shieldv1.HeartbeatResponse
	r.json(t, &hb)
	if r.status != 200 || hb.PolicyVersion != 1 || hb.HeartbeatSeconds != 15 {
		t.Fatalf("heartbeat: %d %s", r.status, r.body)
	}
	noCert := send(t, owner.c, "POST", e.agents.URL+"/v1/agent/heartbeat", heartbeatBody("none", 0), nil)
	if noCert.status != 401 {
		t.Fatalf("heartbeat sin certificado: %d", noCert.status)
	}
	if r := ag.do("GET", "/v1/agent/commands", nil); r.status != 200 || strings.TrimSpace(string(r.body)) != `{"commands":[]}` {
		t.Fatalf("commands: %d %s", r.status, r.body)
	}

	// ---- eventos ----
	now := e.clk.Now()
	sigEv := map[string]any{"id": domain.NewID(), "kind": "signal", "ts": now, "signal": map[string]any{
		"id": "s1", "ts": now, "type": "mass_file_modification", "severity": 0.8, "confidence": 0.7, "p": 0.56, "pid": 4242,
		"image": `C:\Program Files\Contoso\erp.exe`, "image_sha256": strings.Repeat("ab", 32), "signer": "Contoso Ltd",
		"path": `C:\Users\juan\Documents\a.docx`, "allowed": false}}
	decEv := map[string]any{"id": domain.NewID(), "kind": "decision", "ts": now.Add(time.Second), "decision": map[string]any{
		"id": "d1", "ts": now.Add(time.Second), "level": "critical", "prev_level": "none", "score": 91,
		"contributors": []map[string]any{{"type": "mass_file_modification", "p": 0.56, "n": 3}}, "mode": "shadow", "protected": false,
		"actions": []map[string]any{{"kind": "request_approval", "would_have": true}, {"kind": "kill_process", "would_have": true, "target_pid": 4242},
			{"kind": "cut_smb", "would_have": true}, {"kind": "isolate_full", "would_have": true}},
		"attributed_pid": 4242, "attributed_image": `C:\Program Files\Contoso\erp.exe`, "policy_version": 1}}
	audEv := map[string]any{"id": domain.NewID(), "kind": "audit", "ts": now, "audit": map[string]any{
		"kind": "policy_rejected_guardrail", "message": "umbral critical fuera de rango", "detail": map[string]string{"version": "9"}}}
	tamperEv := map[string]any{"id": domain.NewID(), "kind": "signal", "ts": now, "signal": map[string]any{
		"id": "s2", "ts": now, "type": "agent_tamper", "severity": 1, "confidence": 1, "p": 1, "allowed": false,
		"detail": map[string]string{"reason": "servicio detenido"}}}
	badEv := map[string]any{"id": "no-es-uuid", "kind": "signal", "ts": now}
	batch := map[string]any{"events": []any{sigEv, decEv, audEv, tamperEv, badEv}}
	var br shieldv1.EventBatchResult
	r = ag.do("POST", "/v1/agent/events", batch)
	r.json(t, &br)
	if r.status != 200 || br.Accepted != 4 || br.Rejected != 1 || br.Duplicates != 0 {
		t.Fatalf("lote: %d %s", r.status, r.body)
	}
	r = ag.do("POST", "/v1/agent/events", batch)
	r.json(t, &br)
	if br.Accepted != 0 || br.Duplicates != 4 || br.Rejected != 1 {
		t.Fatalf("reenvío idempotente: %s", r.body)
	}

	// ---- incidente en sombra ----
	var incs struct {
		Incidents []struct {
			ID, Title, Status, Level string
			Shadow                   bool
			WouldHave                []shieldv1.Action `json:"would_have"`
		} `json:"incidents"`
	}
	owner.do("GET", "/incidents", nil).json(t, &incs)
	if len(incs.Incidents) != 1 {
		t.Fatalf("incidentes: %+v", incs)
	}
	inc := incs.Incidents[0]
	if !inc.Shadow || inc.Level != "critical" || inc.Status != "open" || len(inc.WouldHave) != 4 ||
		!strings.Contains(inc.Title, "modo sombra") || !strings.Contains(inc.Title, "aislado el host") {
		t.Fatalf("incidente en sombra inesperado: %+v", inc)
	}
	var detail struct {
		Events    []json.RawMessage `json:"events"`
		Decisions []json.RawMessage `json:"decisions"`
		Signals   []json.RawMessage `json:"signals"`
	}
	owner.do("GET", "/incidents/"+inc.ID, nil).json(t, &detail)
	if len(detail.Decisions) != 1 || len(detail.Signals) < 1 || len(detail.Events) < 1 {
		t.Fatalf("detalle del incidente: %d decisiones, %d señales, %d eventos", len(detail.Decisions), len(detail.Signals), len(detail.Events))
	}

	// ---- alertas ----
	var alerts struct {
		Alerts []struct {
			ID, Kind     string
			Acknowledged bool
		} `json:"alerts"`
	}
	owner.do("GET", "/alerts", nil).json(t, &alerts)
	kinds := map[string]string{}
	for _, a := range alerts.Alerts {
		kinds[a.Kind] = a.ID
	}
	if kinds["policy_rejected_guardrail"] == "" || kinds["tamper"] == "" {
		t.Fatalf("faltan alertas: %+v", alerts)
	}
	if r := owner.do("POST", "/alerts/"+kinds["tamper"]+"/ack", nil); r.status != 204 {
		t.Fatalf("ack: %d %s", r.status, r.body)
	}

	// ---- usuarios: analyst y viewer ----
	analystEmail, viewerEmail := "analyst@acme-"+suffix+".test", "viewer@acme-"+suffix+".test"
	for email, role := range map[string]string{analystEmail: "analyst", viewerEmail: "viewer"} {
		if r := owner.sensitive("POST", "/users", map[string]string{"email": email, "role": role, "password": "otra-contraseña-larga"}); r.status != 201 {
			t.Fatalf("alta de %s: %d %s", role, r.status, r.body)
		}
	}
	if r := owner.sensitive("POST", "/users", map[string]string{"email": "x@y.test", "role": "platform_admin", "password": "otra-contraseña-larga"}); r.status != 400 {
		t.Fatalf("platform_admin en un tenant de cliente: %d", r.status)
	}
	viewer := e.web(t)
	viewer.login(viewerEmail, "otra-contraseña-larga")
	if r := viewer.do("POST", "/incidents/"+inc.ID+"/status", map[string]string{"status": "resolved"}); r.status != 403 {
		t.Fatalf("viewer clasificando: %d", r.status)
	}
	if r := viewer.do("GET", "/users", nil); r.status != 403 {
		t.Fatalf("viewer listando usuarios: %d", r.status)
	}
	analyst := e.web(t)
	analyst.login(analystEmail, "otra-contraseña-larga")

	// ---- falso positivo y allowlist sugerida ----
	r = analyst.do("POST", "/incidents/"+inc.ID+"/status", map[string]string{"status": "false_positive", "note": "es el ERP"})
	if r.status != 200 || !strings.Contains(string(r.body), `"status":"false_positive"`) {
		t.Fatalf("falso positivo: %d %s", r.status, r.body)
	}
	if r := analyst.do("POST", "/incidents/"+inc.ID+"/comments", map[string]string{"text": "confirmado con el usuario"}); r.status != 201 {
		t.Fatalf("comentario: %d %s", r.status, r.body)
	}
	var detail2 struct {
		Events []struct {
			Kind string          `json:"kind"`
			Data json.RawMessage `json:"data"`
		} `json:"events"`
	}
	analyst.do("GET", "/incidents/"+inc.ID, nil).json(t, &detail2)
	var suggestion map[string]any
	for _, ev := range detail2.Events {
		if ev.Kind == "status_changed" {
			var d struct {
				S map[string]any `json:"allowlist_suggestion"`
			}
			_ = json.Unmarshal(ev.Data, &d)
			suggestion = d.S
		}
	}
	if suggestion == nil || suggestion["kind"] != "signer" || suggestion["path_prefix"] != `C:\Program Files\Contoso\` {
		t.Fatalf("sugerencia de allowlist: %+v", suggestion)
	}
	entry := map[string]any{"id": "lo-ignora-el-servidor", "kind": "signer", "signer": suggestion["signer"],
		"path_prefix": suggestion["path_prefix"], "host_id": suggestion["host_id"], "reason": "ERP de Contoso"}
	if r := analyst.sensitive("POST", "/allowlist", entry); r.status != 403 {
		t.Fatalf("analyst sin incidente de falso positivo: %d %s", r.status, r.body)
	}
	r = analyst.sensitive("POST", "/allowlist?incident_id="+inc.ID, entry)
	if r.status != 201 {
		t.Fatalf("allowlist desde falso positivo: %d %s", r.status, r.body)
	}
	var added shieldv1.AllowlistEntry
	r.json(t, &added)
	if added.ID == "lo-ignora-el-servidor" || !domain.IsUUID(added.ID) {
		t.Fatalf("el id lo asigna el servidor: %q", added.ID)
	}
	risky := map[string]any{"kind": "signer", "signer": "X", "path_prefix": `C:\Users\juan\Downloads\`, "reason": "x"}
	if r := owner.sensitive("POST", "/allowlist", risky); r.status != 422 || r.code(t) != "guardrail_violation" || !strings.Contains(string(r.body), `"details":[{`) {
		t.Fatalf("allowlist riesgosa: %d %s", r.status, r.body)
	}

	// ---- política firmada v2 al agente ----
	var env shieldv1.SignedEnvelope
	ag.do("GET", "/v1/agent/policy", nil).json(t, &env)
	p2, err := shieldv1.VerifyEnvelope(env, shieldv1.VerifyOptions{Keys: keys, TenantID: tn.ID, AgentID: ag.id, LastSeq: p1.Seq, Now: e.clk.Now(), ClockSkew: time.Hour})
	if err != nil {
		t.Fatalf("la política v2 no verifica: %v", err)
	}
	var body2 shieldv1.Policy
	if err := json.Unmarshal(p2.Body, &body2); err != nil || body2.Version != 2 || len(body2.Allowlist) != 1 || body2.ServerIPs[0] != "203.0.113.10" {
		t.Fatalf("cuerpo v2 inesperado: %+v %v", body2, err)
	}

	// ---- PUT /policy: E1 y guardrails ----
	var pi struct {
		Version int64           `json:"version"`
		Body    shieldv1.Policy `json:"body"`
	}
	owner.do("GET", "/policy", nil).json(t, &pi)
	if pi.Version != 2 {
		t.Fatalf("GET /policy: v%d", pi.Version)
	}
	bad := pi.Body
	bad.Mode = shieldv1.ModeEnforce
	if r := owner.sensitive("PUT", "/policy", map[string]any{"body": bad}); r.status != 422 || r.code(t) != "e1_not_allowed" {
		t.Fatalf("enforce: %d %s", r.status, r.body)
	}
	bad = pi.Body
	bad.Response.AutoEnabled = true
	if r := owner.sensitive("PUT", "/policy", map[string]any{"body": bad}); r.status != 422 || r.code(t) != "e1_not_allowed" {
		t.Fatalf("auto_enabled: %d %s", r.status, r.body)
	}
	bad = pi.Body
	bad.Thresholds.Critical = bad.Thresholds.High
	if r := owner.sensitive("PUT", "/policy", map[string]any{"body": bad}); r.status != 422 || r.code(t) != "guardrail_violation" || !strings.Contains(string(r.body), `"rule":"thresholds"`) {
		t.Fatalf("guardrail: %d %s", r.status, r.body)
	}
	good := pi.Body
	good.Version = 999
	good.Canaries.RotateDays = good.Canaries.RotateDays + 1
	r = owner.sensitive("PUT", "/policy", map[string]any{"body": good})
	if r.status != 200 || !strings.Contains(string(r.body), `"version":3`) {
		t.Fatalf("PUT /policy válido: %d %s", r.status, r.body)
	}
	if r := analyst.sensitive("PUT", "/policy", map[string]any{"body": good}); r.status != 403 {
		t.Fatalf("analyst publicando política: %d", r.status)
	}

	// ---- protegido ----
	r = owner.sensitive("PATCH", "/hosts/"+ag.id, map[string]bool{"protected": true})
	if r.status != 200 || !strings.Contains(string(r.body), `"protected":true`) || !strings.Contains(string(r.body), `"policy_version_current":4`) {
		t.Fatalf("protegido: %d %s", r.status, r.body)
	}

	// ---- renovación de certificado ----
	oldDER := ag.certDER
	_, csr2 := newCSR(t)
	r = ag.do("POST", "/v1/agent/cert/renew", map[string]string{"csr_pem": csr2})
	if r.status != 200 {
		t.Fatalf("renew: %d %s", r.status, r.body)
	}
	var rr shieldv1.CertRenewResponse
	r.json(t, &rr)
	newDER := certDER(t, rr.CertPEM)
	if r := ag.do("POST", "/v1/agent/heartbeat", heartbeatBody("none", 0)); r.status != 401 {
		t.Fatalf("heartbeat con el certificado viejo después de renovar: %d", r.status)
	}
	ag.certDER = newDER
	if r := ag.do("POST", "/v1/agent/heartbeat", heartbeatBody("none", 0)); r.status != 200 {
		t.Fatalf("heartbeat con el certificado nuevo: %d %s", r.status, r.body)
	}
	ag.certDER = oldDER
	if r := ag.do("POST", "/v1/agent/cert/renew", map[string]string{"csr_pem": csr2}); r.status != 401 {
		t.Fatalf("renovar con el certificado viejo cuando el nuevo ya se usó: %d", r.status)
	}
	ag.certDER = newDER

	// ---- worker: heartbeat perdido (una sola vez) ----
	e.clk.Add(2 * time.Minute)
	if _, err := e.svc.CheckSilentHosts(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CheckSilentHosts(ctx); err != nil {
		t.Fatal(err)
	}
	owner.do("GET", "/alerts", nil).json(t, &alerts)
	lost := 0
	for _, a := range alerts.Alerts {
		if a.Kind == "heartbeat_lost" {
			lost++
		}
	}
	if lost != 1 {
		t.Fatalf("alertas heartbeat_lost: %d (tiene que ser exactamente una)", lost)
	}
	var hosts struct {
		Hosts []struct {
			Online bool `json:"online"`
		} `json:"hosts"`
	}
	owner.do("GET", "/hosts", nil).json(t, &hosts)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].Online {
		t.Fatalf("el host debería figurar sin contacto: %s", owner.do("GET", "/hosts", nil).body)
	}
	owner.do("GET", "/incidents?status=open", nil).json(t, &incs)
	if len(incs.Incidents) != 1 || !strings.Contains(incs.Incidents[0].Title, "Sin contacto") {
		t.Fatalf("incidente heartbeat_lost: %+v", incs)
	}
	if r := ag.do("POST", "/v1/agent/heartbeat", heartbeatBody("none", 0)); r.status != 200 {
		t.Fatalf("heartbeat de vuelta: %d", r.status)
	}

	// ---- auditoría ----
	var audit struct {
		Entries []struct{ Action string } `json:"entries"`
		ChainOK bool                      `json:"chain_ok"`
	}
	owner.do("GET", "/audit?limit=1000", nil).json(t, &audit)
	actions := map[string]bool{}
	for _, a := range audit.Entries {
		actions[a.Action] = true
	}
	for _, want := range []string{"tenant_created", "policy_published", "login", "totp_enrolled", "enrollment_tokens_created",
		"agent_enrolled", "agent_policy_rejected", "incident_status_changed", "allowlist_added", "host_protected_changed",
		"agent_cert_renewed", "reauth_totp_failed", "host_heartbeat_lost"} {
		if !actions[want] {
			t.Errorf("falta la acción %q en la auditoría", want)
		}
	}
	if !audit.ChainOK {
		t.Fatal("la cadena de auditoría no verifica")
	}
	if strings.Contains(string(owner.do("GET", "/audit?limit=1000", nil).body), toks.Tokens[1].Token) {
		t.Fatal("la auditoría no puede contener valores de tokens")
	}

	// ---- aislamiento por HTTP ----
	otherEmail := "owner@otro-" + suffix + ".test"
	newTenant(t, e.svc, "Otro "+suffix, otherEmail)
	other := e.web(t)
	other.login(otherEmail, "contraseña-de-prueba-1")
	if r := other.do("GET", "/hosts/"+ag.id, nil); r.status != 404 {
		t.Fatalf("host de otro tenant: %d", r.status)
	}
	if r := other.do("GET", "/incidents/"+inc.ID, nil); r.status != 404 {
		t.Fatalf("incidente de otro tenant: %d", r.status)
	}

	// ---- logout ----
	if r := owner.do("POST", "/auth/logout", nil); r.status != 204 {
		t.Fatalf("logout: %d", r.status)
	}
	if r := owner.do("GET", "/auth/me", nil); r.status != 401 || r.code(t) != "unauthorized" {
		t.Fatalf("me después de logout: %d", r.status)
	}
}

func TestLoginLockoutAndTOTP(t *testing.T) {
	e := newEnv(t)
	email := "lock@x-" + randHex(3) + ".test"
	newTenant(t, e.svc, "Lock", email)
	w := e.web(t)
	for i := 0; i < 5; i++ {
		r := send(t, w.c, "POST", e.app.URL+"/api/v1/auth/login", map[string]string{"email": email, "password": "mala"}, nil)
		if r.status != 401 {
			t.Fatalf("intento %d: %d", i+1, r.status)
		}
	}
	r := send(t, w.c, "POST", e.app.URL+"/api/v1/auth/login", map[string]string{"email": email, "password": "contraseña-de-prueba-1"}, nil)
	if r.status != 423 || r.code(t) != "locked" {
		t.Fatalf("cuenta bloqueada: %d %s", r.status, r.body)
	}
	if r := send(t, w.c, "POST", e.app.URL+"/api/v1/auth/login", map[string]string{"email": "nadie@x.test", "password": "x"}, nil); r.status != 401 {
		t.Fatalf("usuario inexistente: %d", r.status)
	}
	e.clk.Add(16 * time.Minute)
	w.login(email, "contraseña-de-prueba-1")

	// Segundo ingreso: pide TOTP; un código inválido es 401 totp_invalid.
	w2 := e.web(t)
	w2.secret = w.secret
	r = send(t, w2.c, "POST", e.app.URL+"/api/v1/auth/login", map[string]string{"email": email, "password": "contraseña-de-prueba-1"}, nil)
	if r.status != 200 || !strings.Contains(string(r.body), `"next":"totp"`) {
		t.Fatalf("segundo login: %d %s", r.status, r.body)
	}
	if r := send(t, w2.c, "POST", e.app.URL+"/api/v1/auth/totp", map[string]string{"code": "000000"}, nil); r.status != 401 || r.code(t) != "totp_invalid" {
		t.Fatalf("TOTP inválido en el login: %d %s", r.status, r.body)
	}
	if r := send(t, w2.c, "POST", e.app.URL+"/api/v1/auth/totp", map[string]string{"code": w2.totp()}, nil); r.status != 200 {
		t.Fatalf("TOTP válido: %d %s", r.status, r.body)
	}
	if r := send(t, w2.c, "GET", e.app.URL+"/healthz", nil, nil); r.status != 200 || !strings.Contains(string(r.body), `"status":"ok"`) {
		t.Fatalf("healthz: %d %s", r.status, r.body)
	}
}
