package httpapi

import (
	"net/http"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// AgentHandler es el handler del listener de agentes (SHIELD_AGENT_LISTEN).
// Las rutas son /v1/agent/* (agents.<dominio>/v1/agent/...).
func (s *Server) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("POST /v1/agent/heartbeat", s.agentHeartbeat)
	mux.HandleFunc("POST /v1/agent/events", s.agentEvents)
	mux.HandleFunc("GET /v1/agent/policy", s.agentPolicy)
	mux.HandleFunc("GET /v1/agent/commands", s.agentCommands)
	mux.HandleFunc("POST /v1/agent/cert/renew", s.agentRenew)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, shieldv1.ErrorBody{Error: "ruta inexistente", Code: string(domain.CodeNotFound)})
	})
	return s.wrap("agents", mux)
}

func (s *Server) agentHeartbeat(w http.ResponseWriter, r *http.Request) {
	der := s.agentCert(r)
	var req shieldv1.HeartbeatRequest
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	res, err := s.svc.Heartbeat(r.Context(), der, req)
	if err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	if res.ServerIPs == nil {
		res.ServerIPs = []string{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) agentEvents(w http.ResponseWriter, r *http.Request) {
	der := s.agentCert(r)
	var req shieldv1.EventBatch
	if err := decode(w, r, maxEventsBody, &req); err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	res, err := s.svc.IngestEvents(r.Context(), der, req)
	if err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) agentPolicy(w http.ResponseWriter, r *http.Request) {
	env, err := s.svc.AgentPolicy(r.Context(), s.agentCert(r))
	if err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (s *Server) agentCommands(w http.ResponseWriter, r *http.Request) {
	cmds, err := s.svc.AgentCommands(r.Context(), s.agentCert(r))
	if err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"commands": cmds})
}

func (s *Server) agentRenew(w http.ResponseWriter, r *http.Request) {
	der := s.agentCert(r)
	var req shieldv1.CertRenewRequest
	if err := decode(w, r, maxBody, &req); err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	res, err := s.svc.RenewCert(r.Context(), der, req.CSRPEM)
	if err != nil {
		s.writeErr(w, r, err, ctxAgent)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
