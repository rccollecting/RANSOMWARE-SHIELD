// Package httpapi expone los casos de uso por HTTP: la API web/app
// (/api/v1, sesión por cookie) y el canal de los agentes (/v1/agent, mTLS).
package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/app"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
)

// Límites de cuerpo.
const (
	maxBody       = 1 << 20 // 1 MiB
	maxEventsBody = 5 << 20 // 5 MiB (lote de hasta 500 eventos)
)

// ClientCertHeader es el header con el que Caddy pasa el certificado de
// cliente del agente (DER en base64 estándar) en modo proxy-header.
const ClientCertHeader = "X-Shield-Client-Cert"

// Options configura los handlers.
type Options struct {
	Dev            bool
	TrustedProxies []netip.Prefix
	AgentAuthMode  string // app.AgentAuthProxyHeader o app.AgentAuthDirectMTLS
	Version        string
	Log            *slog.Logger
}

// Server agrupa los handlers HTTP.
type Server struct {
	svc  *app.Services
	opts Options
	log  *slog.Logger
}

// New arma el servidor HTTP sobre los casos de uso.
func New(svc *app.Services, opts Options) *Server {
	l := opts.Log
	if l == nil {
		l = slog.Default()
	}
	return &Server{svc: svc, opts: opts, log: l}
}

// ---------- middleware ----------

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// wrap aplica recover, headers de seguridad y log de acceso (sin cuerpos,
// cookies ni headers: nunca se loguean secretos).
func (s *Server) wrap(listener string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		hd := sw.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Cache-Control", "no-store")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic en handler", "listener", listener, "path", r.URL.Path, "panic", rec, "stack", string(debug.Stack()))
				if sw.status == 0 {
					writeJSON(sw, http.StatusInternalServerError, shieldv1.ErrorBody{Error: "error interno", Code: string(domain.CodeInternal)})
				}
			}
			lvl := slog.LevelInfo
			if sw.status >= 500 {
				lvl = slog.LevelWarn
			}
			if r.URL.Path == "/healthz" || r.URL.Path == "/api/v1/healthz" {
				lvl = slog.LevelDebug
			}
			s.log.Log(r.Context(), lvl, "http", "listener", listener, "method", r.Method, "path", r.URL.Path,
				"status", sw.status, "ms", time.Since(start).Milliseconds(), "ip", s.clientIP(r))
		}()
		h.ServeHTTP(sw, r)
	})
}

// clientIP usa X-Forwarded-For solo si la conexión viene de un proxy de
// confianza (Caddy en la misma máquina o red interna); toma la última IP que
// no sea de confianza.
func (s *Server) clientIP(r *http.Request) string {
	remote := remoteAddr(r)
	if !remote.IsValid() {
		return ""
	}
	if !s.trusted(remote) {
		return remote.String()
	}
	xff := r.Header.Values("X-Forwarded-For")
	var parts []string
	for _, v := range xff {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
	}
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(parts[i])
		if err != nil {
			break
		}
		a = a.Unmap()
		if !s.trusted(a) {
			return a.String()
		}
	}
	return remote.String()
}

func remoteAddr(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.opts.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ---------- JSON y errores ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// errCtx cambia el status de los errores de TOTP según dónde ocurren.
type errCtx int

const (
	ctxSession errCtx = iota // sesión válida: TOTP de re-autenticación → 403
	ctxLogin                 // pre-sesión: TOTP inválido → 401
	ctxAgent                 // canal del agente: error de base → 503
)

func statusFor(code domain.ErrorCode, c errCtx) int {
	switch code {
	case domain.CodeUnauthorized:
		return http.StatusUnauthorized
	case domain.CodeTOTPRequired, domain.CodeTOTPInvalid:
		if c == ctxLogin {
			return http.StatusUnauthorized
		}
		return http.StatusForbidden
	case domain.CodeForbidden, domain.CodeCSRF:
		return http.StatusForbidden
	case domain.CodeNotFound:
		return http.StatusNotFound
	case domain.CodeValidation:
		return http.StatusBadRequest
	case domain.CodeGuardrail, domain.CodeE1NotAllowed:
		return http.StatusUnprocessableEntity
	case domain.CodeLocked:
		return http.StatusLocked
	case domain.CodeRateLimited:
		return http.StatusTooManyRequests
	case domain.CodeConflict:
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

func (s *Server) writeErr(w http.ResponseWriter, r *http.Request, err error, c errCtx) {
	if e, ok := domain.AsError(err); ok {
		writeJSON(w, statusFor(e.Code, c), shieldv1.ErrorBody{Error: e.Message, Code: string(e.Code), Details: e.Details})
		return
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeJSON(w, http.StatusRequestEntityTooLarge, shieldv1.ErrorBody{Error: "cuerpo demasiado grande", Code: string(domain.CodeValidation)})
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	if errors.Is(err, app.ErrPKINotReady) {
		s.log.Error("PKI no inicializada", "path", r.URL.Path)
		writeJSON(w, http.StatusServiceUnavailable, shieldv1.ErrorBody{Error: "servicio no disponible: falta inicializar la PKI", Code: string(domain.CodeInternal)})
		return
	}
	s.log.Error("error interno", "path", r.URL.Path, "err", err)
	if c == ctxAgent {
		writeJSON(w, http.StatusServiceUnavailable, shieldv1.ErrorBody{Error: "error transitorio: reintentá más tarde", Code: string(domain.CodeInternal)})
		return
	}
	writeJSON(w, http.StatusInternalServerError, shieldv1.ErrorBody{Error: "error interno", Code: string(domain.CodeInternal)})
}

// decode lee un JSON con límite de tamaño.
func decode(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return domain.Errf(domain.CodeValidation, "JSON inválido: %s", jsonErrMsg(err))
	}
	return nil
}

func jsonErrMsg(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return "el campo " + te.Field + " tiene un tipo incorrecto"
	}
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return "sintaxis"
	}
	if errors.Is(err, context.Canceled) {
		return "cancelado"
	}
	if err.Error() == "EOF" {
		return "cuerpo vacío"
	}
	// time.Parse y otros errores de formato: el mensaje no incluye secretos.
	return truncate(err.Error(), 200)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ---------- health ----------

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	checks := map[string]string{"db": "ok", "pki": "ok"}
	if err := s.svc.Store.Ping(ctx); err != nil {
		checks["db"] = "error"
		writeJSON(w, http.StatusServiceUnavailable, shieldv1.ErrorBody{Error: "la base no responde", Code: string(domain.CodeInternal), Details: checks})
		return
	}
	status := "ok"
	if s.svc.CA == nil {
		checks["pki"] = "sin inicializar"
		status = "degraded"
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": status, "checks": checks})
}

// ---------- certificado del agente ----------

// agentCert devuelve el DER del certificado de cliente según el modo.
func (s *Server) agentCert(r *http.Request) []byte {
	if s.opts.AgentAuthMode == app.AgentAuthDirectMTLS {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			return nil
		}
		return r.TLS.PeerCertificates[0].Raw
	}
	// proxy-header: solo si la conexión viene de un proxy de confianza.
	if !s.trusted(remoteAddr(r)) {
		return nil
	}
	v := strings.TrimSpace(r.Header.Get(ClientCertHeader))
	if v == "" || len(v) > 16*1024 {
		return nil
	}
	if strings.HasPrefix(v, "-----BEGIN") {
		b, _ := pem.Decode([]byte(v))
		if b == nil {
			return nil
		}
		return b.Bytes
	}
	der, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		if der, err = base64.RawStdEncoding.DecodeString(v); err != nil {
			return nil
		}
	}
	return der
}
