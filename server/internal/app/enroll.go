package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// NewEnrollmentToken es un token recién generado (el valor se muestra una vez).
type NewEnrollmentToken struct {
	ID        string
	Token     string
	ExpiresAt time.Time
}

// CreateEnrollmentTokens genera count tokens de un solo uso (owner + TOTP).
func (s *Services) CreateEnrollmentTokens(ctx context.Context, a Actor, totp string, count, ttlHours int, label string) ([]NewEnrollmentToken, error) {
	if err := require(a, domain.PermManageTokens); err != nil {
		return nil, err
	}
	if a.PlatformTenant {
		return nil, domain.Errf(domain.CodeForbidden, "el tenant de plataforma no enrola hosts")
	}
	label, err := checkTokenRequest(count, ttlHours, label)
	if err != nil {
		return nil, err
	}
	var out []NewEnrollmentToken
	err = s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		var ids []string
		var err error
		if out, ids, err = s.insertTokens(ctx, tx, a.Email, count, ttlHours, label); err != nil {
			return err
		}
		// Nunca se auditan los valores de los tokens: solo sus ids.
		return s.audit(ctx, tx, &a, "enrollment_tokens_created", "", map[string]any{
			"count": count, "ttl_hours": ttlHours, "label": label, "ids": ids})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CreateEnrollmentTokensCLI genera tokens desde la consola del servidor
// (`shieldd enroll-token create`). Quien la corre ya tiene la master key y
// la base, así que no se pide TOTP; queda auditada como actor "cli".
func (s *Services) CreateEnrollmentTokensCLI(ctx context.Context, tenantName string, count, ttlHours int, label string) ([]NewEnrollmentToken, error) {
	label, err := checkTokenRequest(count, ttlHours, label)
	if err != nil {
		return nil, err
	}
	tenantID, err := s.tenantIDByName(ctx, tenantName)
	if err != nil {
		return nil, err
	}
	var out []NewEnrollmentToken
	err = s.Store.WithTenant(ctx, tenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var ids []string
		var err error
		if out, ids, err = s.insertTokens(ctx, tx, "cli", count, ttlHours, label); err != nil {
			return err
		}
		return s.auditSystem(ctx, tx, "cli", "enrollment_tokens_created", "", map[string]any{
			"count": count, "ttl_hours": ttlHours, "label": label, "ids": ids})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// tenantIDByName busca un tenant de cliente (no el de plataforma) por nombre,
// sin distinguir mayúsculas.
func (s *Services) tenantIDByName(ctx context.Context, name string) (string, error) {
	name = strings.TrimSpace(name)
	ids, err := s.Store.TenantIDs(ctx)
	if err != nil {
		return "", err
	}
	var found []string
	for _, id := range ids {
		err := s.Store.WithTenant(ctx, id, func(ctx context.Context, tx ports.TenantTx) error {
			tn, err := tx.GetTenant(ctx)
			if err != nil {
				return err
			}
			if !tn.IsPlatform && strings.EqualFold(strings.TrimSpace(tn.Name), name) {
				found = append(found, id)
			}
			return nil
		})
		if err != nil {
			return "", err
		}
	}
	switch len(found) {
	case 0:
		return "", domain.Errf(domain.CodeNotFound, "no hay un tenant de cliente llamado %q", name)
	case 1:
		return found[0], nil
	default:
		return "", domain.Errf(domain.CodeConflict, "hay %d tenants llamados %q", len(found), name)
	}
}

func checkTokenRequest(count, ttlHours int, label string) (string, error) {
	if count < 1 || count > 500 {
		return "", domain.Errf(domain.CodeValidation, "count debe estar entre 1 y 500")
	}
	if ttlHours < 1 || ttlHours > int(domain.MaxEnrollmentTokenTTL/time.Hour) {
		return "", domain.Errf(domain.CodeValidation, "ttl_hours debe estar entre 1 y 72")
	}
	label = strings.TrimSpace(label)
	if len(label) > 200 {
		return "", domain.Errf(domain.CodeValidation, "label admite hasta 200 caracteres")
	}
	return label, nil
}

func (s *Services) insertTokens(ctx context.Context, tx ports.TenantTx, createdBy string, count, ttlHours int, label string) ([]NewEnrollmentToken, []string, error) {
	now := s.now()
	out := make([]NewEnrollmentToken, 0, count)
	ids := make([]string, 0, count)
	for i := 0; i < count; i++ {
		tok, hash := randomToken("st1_")
		e := domain.EnrollmentToken{ID: domain.NewID(), TokenHash: hash, Label: label, CreatedBy: createdBy,
			CreatedAt: now, ExpiresAt: now.Add(time.Duration(ttlHours) * time.Hour)}
		if err := tx.CreateEnrollmentToken(ctx, e); err != nil {
			return nil, nil, err
		}
		out = append(out, NewEnrollmentToken{ID: e.ID, Token: tok, ExpiresAt: e.ExpiresAt})
		ids = append(ids, e.ID)
	}
	return out, ids, nil
}

// ListEnrollmentTokens lista los tokens (sin sus valores).
func (s *Services) ListEnrollmentTokens(ctx context.Context, a Actor) ([]domain.EnrollmentToken, error) {
	if err := require(a, domain.PermManageTokens); err != nil {
		return nil, err
	}
	var out []domain.EnrollmentToken
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		out, err = tx.ListEnrollmentTokens(ctx, 1000)
		return err
	})
	return out, err
}

var errBadEnrollToken = &domain.Error{Code: domain.CodeUnauthorized, Message: "token de enrolamiento inválido, usado o vencido"}

// ErrPKINotReady indica que falta `shieldd pki init`.
var ErrPKINotReady = errors.New("la PKI de agentes no está inicializada: corré `shieldd pki init`")

// Enroll consume el token (una sola vez, atómico), crea el host, emite el
// certificado y devuelve todo lo que el agente necesita.
func (s *Services) Enroll(ctx context.Context, req shieldv1.EnrollRequest, ip string) (shieldv1.EnrollResponse, error) {
	var resp shieldv1.EnrollResponse
	if !s.EnrollLimiter.Allow(ip) {
		return resp, &domain.Error{Code: domain.CodeRateLimited, Message: "demasiados intentos de enrolamiento: esperá un minuto"}
	}
	if s.CA == nil {
		return resp, ErrPKINotReady
	}
	req.Hostname = strings.TrimSpace(req.Hostname)
	if req.Token == "" || len(req.Token) > 256 {
		return resp, errBadEnrollToken
	}
	if req.Hostname == "" || len(req.Hostname) > 255 || len(req.OSVersion) > 255 || len(req.AgentVersion) > 64 ||
		len(req.MachineID) > 255 || req.CSRPEM == "" || len(req.CSRPEM) > 16*1024 {
		return resp, domain.Errf(domain.CodeValidation, "faltan datos del host o son demasiado largos (hostname, csr_pem, os_version, agent_version, machine_id)")
	}
	tenantID, tokenID, err := s.Store.LookupEnrollmentToken(ctx, HashToken(req.Token))
	if domain.IsNotFound(err) {
		s.Log.Warn("enrolamiento rechazado: token desconocido", "ip", ip)
		return resp, errBadEnrollToken
	}
	if err != nil {
		return resp, err
	}
	now := s.now()
	err = s.Store.WithTenant(ctx, tenantID, func(ctx context.Context, tx ports.TenantTx) error {
		ok, err := tx.ConsumeEnrollmentToken(ctx, tokenID, now)
		if err != nil {
			return err
		}
		if !ok {
			return errBadEnrollToken
		}
		hostID := domain.NewID()
		cert, err := s.CA.IssueAgentCert([]byte(req.CSRPEM), tenantID, hostID, now)
		if err != nil {
			return domain.Errf(domain.CodeValidation, "CSR inválido: %v", err)
		}
		var bg [32]byte
		if _, err := rand.Read(bg[:]); err != nil {
			return err
		}
		bgSealed, err := s.Sealer.Seal(bg[:], "breakglass:"+hostID)
		if err != nil {
			return err
		}
		h := domain.Host{ID: hostID, Hostname: req.Hostname, OSVersion: req.OSVersion, AgentVersion: req.AgentVersion,
			MachineID: req.MachineID, CertSerial: cert.Serial, CertNotAfter: cert.NotAfter, BreakglassSecretEnc: bgSealed, EnrolledAt: now}
		if err := tx.CreateHost(ctx, h); err != nil {
			return err
		}
		if err := tx.SetTokenHost(ctx, tokenID, hostID); err != nil {
			return err
		}
		pol, err := tx.LatestPolicy(ctx)
		if err != nil {
			return err
		}
		keys, err := tx.TenantKeys(ctx)
		if err != nil {
			return err
		}
		tks := make([]shieldv1.TenantKey, 0, len(keys))
		for _, k := range keys {
			tks = append(tks, shieldv1.TenantKey{KID: k.KID, PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey)})
		}
		resp = shieldv1.EnrollResponse{
			AgentID: hostID, TenantID: tenantID, CertPEM: string(cert.CertPEM), CAChainPEM: string(s.CA.ChainPEM()),
			AgentsURL: s.Settings.AgentsURL, ServerIPs: append([]string{}, s.Settings.PublicIPs...), TenantKeys: tks,
			Policy: pol.Envelope, BreakglassSecret: base64.StdEncoding.EncodeToString(bg[:]),
			HeartbeatSeconds: s.Settings.HeartbeatSeconds,
		}
		return s.auditSystem(ctx, tx, "agent:"+hostID, "agent_enrolled", "host:"+hostID, map[string]string{
			"hostname": req.Hostname, "machine_id": req.MachineID, "agent_version": req.AgentVersion,
			"token_id": tokenID, "cert_serial": cert.Serial, "ip": ip})
	})
	if err != nil {
		return shieldv1.EnrollResponse{}, err
	}
	if resp.ServerIPs == nil {
		resp.ServerIPs = []string{}
	}
	return resp, nil
}
