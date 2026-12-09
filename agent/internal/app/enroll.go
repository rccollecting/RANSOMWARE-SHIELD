package app

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// ErrAlreadyEnrolled indica que ya hay identidad guardada.
var ErrAlreadyEnrolled = errors.New("el agente ya está enrolado")

// EnrollParams son los datos del instalador.
type EnrollParams struct {
	ServerURL    string
	Token        string
	ServerCAPEM  []byte // contenido de --server-ca-file (opcional)
	CAPin        string // --ca-pin (opcional)
	AgentVersion string
}

// EnrollDeps son los adaptadores del enrolamiento.
type EnrollDeps struct {
	Store     ports.Store
	Protector ports.SecretProtector
	Enroller  ports.Enroller
	Host      ports.HostInfo
	Clock     ports.Clock
	Logger    *slog.Logger
}

// Enroll sigue el flujo del design §9.4: genera la clave P-256 en el host,
// manda el CSR con el token de un solo uso, valida la respuesta (certificado
// de esta clave con el SAN URI del agente, claves del tenant, secreto
// break-glass), guarda todo con la clave y el secreto cifrados y verifica la
// política firmada (firma + guardrails). El token nunca se persiste.
func Enroll(ctx context.Context, p EnrollParams, d EnrollDeps) (ports.Identity, error) {
	if d.Clock == nil {
		d.Clock = ports.SystemClock{}
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if _, ok, err := d.Store.LoadIdentity(); err != nil {
		return ports.Identity{}, err
	} else if ok {
		return ports.Identity{}, ErrAlreadyEnrolled
	}
	if strings.TrimSpace(p.Token) == "" {
		return ports.Identity{}, errors.New("falta el token de enrolamiento")
	}

	key, csr, err := NewKeyAndCSR(d.Host.Hostname)
	if err != nil {
		return ports.Identity{}, err
	}
	resp, err := d.Enroller.Enroll(ctx, shieldv1.EnrollRequest{
		Token: p.Token, CSRPEM: csr, Hostname: d.Host.Hostname, OSVersion: d.Host.OSVersion,
		AgentVersion: p.AgentVersion, MachineID: d.Host.MachineID,
	})
	if err != nil {
		return ports.Identity{}, fmt.Errorf("enrolamiento rechazado: %w", err)
	}

	// Validación de la respuesta.
	if resp.AgentID == "" || resp.TenantID == "" {
		return ports.Identity{}, errors.New("respuesta de enrolamiento sin agent_id o tenant_id")
	}
	if _, err := normalizeHTTPS(resp.AgentsURL); err != nil {
		return ports.Identity{}, fmt.Errorf("agents_url inválida: %w", err)
	}
	now := d.Clock.Now()
	_, leaf, err := BuildClientCert(resp.CertPEM, resp.CAChainPEM, key)
	if err != nil {
		return ports.Identity{}, err
	}
	if err := CheckAgentCert(leaf, resp.TenantID, resp.AgentID, now); err != nil {
		return ports.Identity{}, err
	}
	keys, err := domain.ParseTenantKeys(resp.TenantKeys)
	if err != nil {
		return ports.Identity{}, err
	}
	bg, err := base64.StdEncoding.DecodeString(resp.BreakglassSecret)
	if err != nil || len(bg) != 32 {
		return ports.Identity{}, errors.New("secreto break-glass inválido (se esperan 32 bytes en base64)")
	}

	// Secretos cifrados en reposo.
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return ports.Identity{}, err
	}
	keyBlob, err := d.Protector.Protect(der)
	zero(der)
	if err != nil {
		return ports.Identity{}, fmt.Errorf("cifrar la clave: %w", err)
	}
	bgBlob, err := d.Protector.Protect(bg)
	zero(bg)
	if err != nil {
		return ports.Identity{}, fmt.Errorf("cifrar el secreto break-glass: %w", err)
	}

	var ips []string
	for _, s := range resp.ServerIPs {
		if strings.TrimSpace(s) != "" {
			ips = append(ips, s)
		}
	}
	id := ports.Identity{
		AgentID: resp.AgentID, TenantID: resp.TenantID, Hostname: d.Host.Hostname,
		ServerURL: p.ServerURL, AgentsURL: resp.AgentsURL,
		CertPEM: resp.CertPEM, CAChainPEM: resp.CAChainPEM,
		KeyBlob: keyBlob, BreakglassBlob: bgBlob,
		TenantKeys: resp.TenantKeys, ServerIPs: ips,
		ServerCAPEM: string(p.ServerCAPEM), CAPin: p.CAPin,
		HeartbeatSeconds: resp.HeartbeatSeconds, EnrolledAt: now,
	}
	if err := d.Store.SaveIdentity(id); err != nil {
		return ports.Identity{}, err
	}

	// Política inicial: se verifica igual que cualquier otra. Si no pasa,
	// el agente queda enrolado (el token ya se consumió) y arranca en sombra
	// con los valores embebidos; el próximo heartbeat la vuelve a pedir.
	audit := NewAuditor(d.Store, d.Clock, d.Logger, nil)
	anchor := domain.TrustAnchor{Keys: keys, TenantID: id.TenantID, AgentID: id.AgentID}
	res := domain.ApplyPolicy(resp.Policy, anchor, shieldv1.DefaultPolicy(), 0, now)
	if res.Accepted {
		if err := d.Store.SavePolicy(ports.PolicyRecord{Envelope: resp.Policy, Seq: res.Payload.Seq,
			Version: res.Policy.Version, AppliedAt: now}); err != nil {
			return id, err
		}
	}
	for _, e := range domain.PolicyAudit(res, "enroll") {
		audit.Record(e)
	}
	d.Logger.Info("agente enrolado", "agent_id", id.AgentID, "tenant_id", id.TenantID,
		"agents_url", id.AgentsURL, "policy_ok", res.Accepted)
	return id, nil
}

func normalizeHTTPS(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "https://") || len(s) <= len("https://") {
		return "", fmt.Errorf("%q no es una URL https", raw)
	}
	return s, nil
}
