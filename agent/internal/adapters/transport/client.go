package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Límites y timeouts.
const (
	DefaultTimeout   = 30 * time.Second
	maxResponseBytes = 8 << 20
	maxErrorBytes    = 64 << 10
)

// Rutas del contrato (contracts/openapi/shield.v1.yaml).
const (
	PathEnroll    = "/api/v1/agent/enroll"
	PathHeartbeat = "/v1/agent/heartbeat"
	PathEvents    = "/v1/agent/events"
	PathPolicy    = "/v1/agent/policy"
	PathCommands  = "/v1/agent/commands"
	PathCertRenew = "/v1/agent/cert/renew"
)

// Options configura un cliente.
type Options struct {
	Trust     TrustOptions
	Timeout   time.Duration // tope por pedido (default 30 s)
	UserAgent string
}

// NormalizeBaseURL valida que la URL sea https://host[:puerto][/ruta] sin
// credenciales, query ni fragmento, y le saca la barra final y los sufijos
// conocidos (/api/v1 o /v1) para poder agregar las rutas del contrato.
func NormalizeBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("URL %q inválida: %w", raw, err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("URL %q: solo se acepta https", raw)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("URL %q: hace falta https://host[:puerto] sin usuario, query ni fragmento", raw)
	}
	p := strings.TrimRight(u.Path, "/")
	for _, suf := range []string{"/api/v1", "/v1"} {
		p = strings.TrimSuffix(p, suf)
	}
	u.Path = p
	u.RawPath = ""
	return u, nil
}

type baseClient struct {
	base *url.URL
	http *http.Client
	tr   *http.Transport
	ua   string
}

func newBase(rawURL string, o Options, getCert func(*tls.CertificateRequestInfo) (*tls.Certificate, error)) (*baseClient, error) {
	u, err := NormalizeBaseURL(rawURL)
	if err != nil {
		return nil, err
	}
	tlsCfg, err := clientTLS(u.Hostname(), o.Trust, getCert)
	if err != nil {
		return nil, err
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          4,
		ForceAttemptHTTP2:     true,
	}
	ua := o.UserAgent
	if ua == "" {
		ua = "shield-agent"
	}
	return &baseClient{base: u, http: &http.Client{Transport: tr, Timeout: o.Timeout}, tr: tr, ua: ua}, nil
}

func (c *baseClient) url(path string) string {
	u := *c.base
	u.Path = c.base.Path + path
	return u.String()
}

// do manda in (si no es nil) como JSON y decodifica la respuesta 2xx en out.
func (c *baseClient) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.ua)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		se := &ports.StatusError{Status: resp.StatusCode}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBytes))
		var eb shieldv1.ErrorBody
		if json.Unmarshal(raw, &eb) == nil && (eb.Error != "" || eb.Code != "") {
			se.Code, se.Message = eb.Code, eb.Error
		} else {
			se.Message = strings.TrimSpace(string(raw))
			if len(se.Message) > 200 {
				se.Message = se.Message[:200]
			}
			if se.Message == "" {
				se.Message = http.StatusText(resp.StatusCode)
			}
		}
		return se
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		return nil
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("respuesta de %s mal formada: %w", path, err)
	}
	return nil
}

// ---------------------------------------------------------------- enroll

// EnrollClient habla con app.<dominio>/api/v1/agent/enroll (token de un
// solo uso, sin certificado de cliente).
type EnrollClient struct{ c *baseClient }

var _ ports.Enroller = (*EnrollClient)(nil)

// NewEnrollClient arma el cliente de enrolamiento.
func NewEnrollClient(serverURL string, o Options) (*EnrollClient, error) {
	c, err := newBase(serverURL, o, nil)
	if err != nil {
		return nil, err
	}
	return &EnrollClient{c: c}, nil
}

// Enroll manda el pedido de enrolamiento.
func (e *EnrollClient) Enroll(ctx context.Context, req shieldv1.EnrollRequest) (shieldv1.EnrollResponse, error) {
	var resp shieldv1.EnrollResponse
	err := e.c.do(ctx, http.MethodPost, PathEnroll, req, &resp)
	return resp, err
}

// ----------------------------------------------------------------- agente

// AgentClient habla con agents_url/v1/agent/* con mTLS.
type AgentClient struct {
	c    *baseClient
	cert *certHolder
}

var _ ports.ControlPlane = (*AgentClient)(nil)

// NewAgentClient arma el cliente mTLS. El certificado se carga con
// SetClientCertificate (y se cambia en caliente al renovar).
func NewAgentClient(agentsURL string, o Options) (*AgentClient, error) {
	h := &certHolder{}
	c, err := newBase(agentsURL, o, h.get)
	if err != nil {
		return nil, err
	}
	return &AgentClient{c: c, cert: h}, nil
}

// SetClientCertificate cambia el certificado y fuerza conexiones nuevas.
func (a *AgentClient) SetClientCertificate(cert tls.Certificate) {
	a.cert.set(cert)
	a.c.tr.CloseIdleConnections()
}

// Heartbeat manda POST /v1/agent/heartbeat.
func (a *AgentClient) Heartbeat(ctx context.Context, req shieldv1.HeartbeatRequest) (shieldv1.HeartbeatResponse, error) {
	var resp shieldv1.HeartbeatResponse
	err := a.c.do(ctx, http.MethodPost, PathHeartbeat, req, &resp)
	return resp, err
}

// SendEvents manda un lote (≤ 500) a POST /v1/agent/events.
func (a *AgentClient) SendEvents(ctx context.Context, b shieldv1.EventBatch) (shieldv1.EventBatchResult, error) {
	var res shieldv1.EventBatchResult
	if len(b.Events) > 500 {
		return res, errors.New("lote de más de 500 eventos")
	}
	err := a.c.do(ctx, http.MethodPost, PathEvents, b, &res)
	return res, err
}

// FetchPolicy pide GET /v1/agent/policy (sobre firmado: lo verifica el dominio).
func (a *AgentClient) FetchPolicy(ctx context.Context) (shieldv1.SignedEnvelope, error) {
	var env shieldv1.SignedEnvelope
	err := a.c.do(ctx, http.MethodGet, PathPolicy, nil, &env)
	return env, err
}

// FetchCommands pide GET /v1/agent/commands (E1: siempre vacío).
func (a *AgentClient) FetchCommands(ctx context.Context) ([]shieldv1.SignedEnvelope, error) {
	var out struct {
		Commands []shieldv1.SignedEnvelope `json:"commands"`
	}
	err := a.c.do(ctx, http.MethodGet, PathCommands, nil, &out)
	return out.Commands, err
}

// RenewCert manda POST /v1/agent/cert/renew con un CSR de una clave nueva.
func (a *AgentClient) RenewCert(ctx context.Context, req shieldv1.CertRenewRequest) (shieldv1.CertRenewResponse, error) {
	var resp shieldv1.CertRenewResponse
	err := a.c.do(ctx, http.MethodPost, PathCertRenew, req, &resp)
	return resp, err
}
