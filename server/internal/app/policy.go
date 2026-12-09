package app

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/contracts/policyguard"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// ChangeKind es el tipo de cambio de política.
type ChangeKind string

const (
	ChangePolicyBody    ChangeKind = "policy"
	ChangeAllowlistAdd  ChangeKind = "allowlist_add"
	ChangeAllowlistDel  ChangeKind = "allowlist_delete"
	ChangeProtected     ChangeKind = "protected"
	ChangeAllowlistByFP ChangeKind = "allowlist_from_false_positive"
)

// ChangeGate decide quién puede aplicar un cambio de política. En E1 la
// implementa SinglePersonGate (una persona + TOTP + auditoría); en E2 se
// reemplaza por FourEyesGate (pedido pendiente + segundo aprobador).
type ChangeGate interface {
	Authorize(a Actor, kind ChangeKind, reductions []policyguard.Reduction) error
	FourEyes() bool
}

// SinglePersonGate: owner (o analyst+ para allowlist desde un falso
// positivo). El TOTP lo exige withStepUp antes de llegar acá.
type SinglePersonGate struct{}

// Authorize implementa ChangeGate.
func (SinglePersonGate) Authorize(a Actor, kind ChangeKind, _ []policyguard.Reduction) error {
	if kind == ChangeAllowlistByFP {
		return require(a, domain.PermAllowlistFromFP)
	}
	return require(a, domain.PermPolicyChange)
}

// FourEyes informa si el gate exige dos personas (E1: no).
func (SinglePersonGate) FourEyes() bool { return false }

// PolicyInfo es la vista de la política vigente (contrato PolicyInfo).
type PolicyInfo struct {
	Record       domain.PolicyRecord
	HostsTotal   int
	HostsApplied int
}

func guardrailError(vs []policyguard.Violation) error {
	msgs := make([]string, 0, len(vs))
	for _, v := range vs {
		msgs = append(msgs, v.String())
	}
	return &domain.Error{Code: domain.CodeGuardrail,
		Message: "la política viola los límites de seguridad del agente: " + strings.Join(msgs, "; "), Details: vs}
}

// derivedPolicy lee de Postgres lo que la política toma de los datos.
func (s *Services) derivedPolicy(ctx context.Context, tx ports.TenantTx, now time.Time) (domain.PolicyDerived, error) {
	recs, err := tx.ListAllowlist(ctx)
	if err != nil {
		return domain.PolicyDerived{}, err
	}
	entries := make([]shieldv1.AllowlistEntry, 0, len(recs))
	for _, r := range recs {
		entries = append(entries, r.AllowlistEntry)
	}
	prot, err := tx.ProtectedHostIDs(ctx)
	if err != nil {
		return domain.PolicyDerived{}, err
	}
	return domain.PolicyDerived{
		Allowlist:        domain.ActiveAllowlist(entries, now),
		Protected:        prot,
		ServerIPs:        append([]string{}, s.Settings.PublicIPs...),
		HeartbeatSeconds: s.Settings.HeartbeatSeconds,
	}, nil
}

// PreparePolicy compone la versión nueva y aplica las reglas de E1 y los
// guardrails. Es pura: la usan publishPolicy y los tests.
func PreparePolicy(base shieldv1.Policy, prev *shieldv1.Policy, d domain.PolicyDerived, version int64, change *shieldv1.PolicyChange) (shieldv1.Policy, []policyguard.Reduction, error) {
	p := domain.ComposePolicy(base, d, version, change)
	if err := domain.CheckE1(p); err != nil {
		return p, nil, err
	}
	if vs := policyguard.Validate(p); len(vs) > 0 {
		return p, nil, guardrailError(vs)
	}
	var reds []policyguard.Reduction
	if prev != nil {
		reds = policyguard.Classify(*prev, p)
	}
	return p, reds, nil
}

// publishPolicy arma, valida, firma y guarda la versión N+1 dentro de tx.
// cfg nil = conservar la configuración de la versión vigente.
func (s *Services) publishPolicy(ctx context.Context, tx ports.TenantTx, a *Actor, cfg *shieldv1.Policy, kind ChangeKind, summary string) (domain.PolicyRecord, error) {
	now := s.now()
	tn, err := tx.LockTenant(ctx) // serializa publicaciones del tenant
	if err != nil {
		return domain.PolicyRecord{}, err
	}
	var prev *shieldv1.Policy
	var version int64 = 1
	base := shieldv1.DefaultPolicy()
	latest, err := tx.LatestPolicy(ctx)
	switch {
	case err == nil:
		prev = &latest.Body
		version = latest.Version + 1
		base = latest.Body
	case domain.IsNotFound(err):
	default:
		return domain.PolicyRecord{}, err
	}
	if cfg != nil {
		base = *cfg
		if prev != nil {
			// El killswitch_epoch lo maneja el servidor (E2), no PUT /policy.
			base.KillswitchEpoch = prev.KillswitchEpoch
		}
	}
	d, err := s.derivedPolicy(ctx, tx, now)
	if err != nil {
		return domain.PolicyRecord{}, err
	}
	change := &shieldv1.PolicyChange{RequestedBy: "system", Summary: truncate(summary, 500)}
	if a != nil {
		change.RequestedBy = a.Email
	}
	p, reds, err := PreparePolicy(base, prev, d, version, change)
	if err != nil {
		return domain.PolicyRecord{}, err
	}
	if a != nil && s.Gate != nil {
		if err := s.Gate.Authorize(*a, kind, reds); err != nil {
			return domain.PolicyRecord{}, err
		}
	}
	key, err := tx.ActiveTenantKey(ctx)
	if err != nil {
		if domain.IsNotFound(err) {
			return domain.PolicyRecord{}, fmt.Errorf("el tenant no tiene clave de firma activa")
		}
		return domain.PolicyRecord{}, err
	}
	priv, err := s.Sealer.Open(key.PrivateKeyEnc, tenantKeyAAD(tn.ID, key.KID))
	if err != nil {
		return domain.PolicyRecord{}, fmt.Errorf("no se pudo abrir la clave de firma del tenant: %w", err)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return domain.PolicyRecord{}, fmt.Errorf("clave de firma del tenant con tamaño inválido")
	}
	body, err := json.Marshal(p)
	if err != nil {
		return domain.PolicyRecord{}, err
	}
	seq := tn.EnvelopeSeq + 1
	env, err := shieldv1.SignEnvelope(shieldv1.EnvelopePayload{
		Kind: shieldv1.KindPolicy, TenantID: tn.ID, Target: "*", Seq: seq, IssuedAt: now, Body: body,
	}, key.KID, ed25519.PrivateKey(priv))
	if err != nil {
		return domain.PolicyRecord{}, err
	}
	if err := tx.SetEnvelopeSeq(ctx, seq); err != nil {
		return domain.PolicyRecord{}, err
	}
	rec := domain.PolicyRecord{TenantID: tn.ID, Version: version, Seq: seq, Body: p, Envelope: env,
		Reductions: toDomainReductions(reds), CreatedAt: now, CreatedBy: change.RequestedBy}
	if err := tx.InsertPolicy(ctx, rec); err != nil {
		return domain.PolicyRecord{}, err
	}
	if err := tx.SetTenantMode(ctx, string(p.Mode), p.Response.AutoEnabled); err != nil {
		return domain.PolicyRecord{}, err
	}
	payload := map[string]any{"version": version, "seq": seq, "kind": string(kind), "summary": change.Summary,
		"reductions": rec.Reductions, "kid": key.KID, "gate": "single_person"}
	if a != nil {
		err = s.audit(ctx, tx, a, "policy_published", fmt.Sprintf("policy:v%d", version), payload)
	} else {
		err = s.auditSystem(ctx, tx, "system", "policy_published", fmt.Sprintf("policy:v%d", version), payload)
	}
	return rec, err
}

func toDomainReductions(rs []policyguard.Reduction) []domain.Reduction {
	out := make([]domain.Reduction, 0, len(rs))
	for _, r := range rs {
		out = append(out, domain.Reduction{Rule: r.Rule, Detail: r.Detail})
	}
	return out
}

func tenantKeyAAD(tenantID, kid string) string { return "tenant_key:" + tenantID + ":" + kid }

func (s *Services) policyInfo(ctx context.Context, tx ports.TenantTx, rec domain.PolicyRecord) (PolicyInfo, error) {
	total, applied, err := tx.CountHostsApplied(ctx, rec.Version)
	if err != nil {
		return PolicyInfo{}, err
	}
	return PolicyInfo{Record: rec, HostsTotal: total, HostsApplied: applied}, nil
}

// GetPolicy devuelve la versión vigente.
func (s *Services) GetPolicy(ctx context.Context, a Actor) (PolicyInfo, error) {
	if err := require(a, domain.PermRead); err != nil {
		return PolicyInfo{}, err
	}
	var out PolicyInfo
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		rec, err := tx.LatestPolicy(ctx)
		if err != nil {
			return err
		}
		out, err = s.policyInfo(ctx, tx, rec)
		return err
	})
	return out, err
}

// PutPolicy publica una versión nueva con la configuración de body. La
// allowlist, `protegido`, server_ips y heartbeat salen de la base y de la
// configuración: lo que venga en body para esos campos se ignora.
func (s *Services) PutPolicy(ctx context.Context, a Actor, totp string, body shieldv1.Policy) (PolicyInfo, error) {
	if err := s.Gate.Authorize(a, ChangePolicyBody, nil); err != nil {
		return PolicyInfo{}, err
	}
	if err := domain.CheckE1(body); err != nil {
		return PolicyInfo{}, err
	}
	var out PolicyInfo
	err := s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		rec, err := s.publishPolicy(ctx, tx, &a, &body, ChangePolicyBody, "cambio de configuración de la política")
		if err != nil {
			return err
		}
		out, err = s.policyInfo(ctx, tx, rec)
		return err
	})
	return out, err
}

// ListAllowlist devuelve las entradas (incluidas las vencidas).
func (s *Services) ListAllowlist(ctx context.Context, a Actor) ([]domain.AllowlistRecord, error) {
	if err := require(a, domain.PermRead); err != nil {
		return nil, err
	}
	var out []domain.AllowlistRecord
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		out, err = tx.ListAllowlist(ctx)
		return err
	})
	return out, err
}

// AddAllowlist agrega una entrada y publica la versión N+1. fromIncident
// (opcional) permite a un analyst pedirla desde un falso positivo.
func (s *Services) AddAllowlist(ctx context.Context, a Actor, totp string, e shieldv1.AllowlistEntry, fromIncident string) (domain.AllowlistRecord, error) {
	kind := ChangeAllowlistAdd
	if fromIncident != "" {
		if !domain.IsUUID(fromIncident) {
			return domain.AllowlistRecord{}, domain.Errf(domain.CodeValidation, "incident_id inválido")
		}
		kind = ChangeAllowlistByFP
	}
	if err := s.Gate.Authorize(a, kind, nil); err != nil {
		return domain.AllowlistRecord{}, err
	}
	rec, err := normalizeAllowlist(e)
	if err != nil {
		return domain.AllowlistRecord{}, err
	}
	now := s.now()
	rec.ID = domain.NewID()
	rec.CreatedAt = now
	rec.CreatedBy = a.Email
	if rec.ExpiresAt != nil && !rec.ExpiresAt.After(now) {
		return domain.AllowlistRecord{}, domain.Errf(domain.CodeValidation, "expires_at tiene que ser futuro")
	}
	err = s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		if fromIncident != "" {
			inc, err := tx.GetIncident(ctx, fromIncident)
			if err != nil {
				return err
			}
			if inc.Status != domain.StatusFalsePositive {
				return domain.Errf(domain.CodeConflict, "el incidente no está marcado como falso positivo")
			}
			rec.Reason = truncate(rec.Reason+" (falso positivo del incidente "+inc.ID+")", 1000)
		}
		if rec.HostID != "" {
			if _, err := tx.GetHost(ctx, rec.HostID); err != nil {
				return domain.Errf(domain.CodeValidation, "host_id no corresponde a un host del tenant")
			}
		}
		if err := tx.InsertAllowlist(ctx, rec); err != nil {
			return err
		}
		if _, err := s.publishPolicy(ctx, tx, &a, nil, kind, "alta de allowlist "+rec.ID); err != nil {
			return err
		}
		return s.audit(ctx, tx, &a, "allowlist_added", "allowlist:"+rec.ID, map[string]any{
			"kind": rec.Kind, "sha256": rec.SHA256, "signer": rec.Signer, "path_prefix": rec.PathPrefix,
			"host_id": rec.HostID, "reason": rec.Reason, "from_incident": fromIncident})
	})
	return rec, err
}

// DeleteAllowlist quita una entrada y publica la versión N+1.
func (s *Services) DeleteAllowlist(ctx context.Context, a Actor, totp, id string) error {
	if err := s.Gate.Authorize(a, ChangeAllowlistDel, nil); err != nil {
		return err
	}
	if !domain.IsUUID(id) {
		return domain.ErrNotFound
	}
	return s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		ok, err := tx.DeleteAllowlist(ctx, id)
		if err != nil {
			return err
		}
		if !ok {
			return domain.ErrNotFound
		}
		if _, err := s.publishPolicy(ctx, tx, &a, nil, ChangeAllowlistDel, "baja de allowlist "+id); err != nil {
			return err
		}
		return s.audit(ctx, tx, &a, "allowlist_deleted", "allowlist:"+id, nil)
	})
}

// SetProtected marca o desmarca `protegido` y publica la versión N+1.
func (s *Services) SetProtected(ctx context.Context, a Actor, totp, hostID string, protected bool) (domain.Host, error) {
	if err := s.Gate.Authorize(a, ChangeProtected, nil); err != nil {
		return domain.Host{}, err
	}
	if !domain.IsUUID(hostID) {
		return domain.Host{}, domain.ErrNotFound
	}
	var h domain.Host
	err := s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		cur, err := tx.GetHost(ctx, hostID)
		if err != nil {
			return err
		}
		if cur.Protected != protected {
			if err := tx.SetHostProtected(ctx, hostID, protected); err != nil {
				return err
			}
			verb := "desmarca"
			if protected {
				verb = "marca"
			}
			if _, err := s.publishPolicy(ctx, tx, &a, nil, ChangeProtected, verb+" protegido en "+cur.Hostname); err != nil {
				return err
			}
			if err := s.audit(ctx, tx, &a, "host_protected_changed", "host:"+hostID,
				map[string]any{"protected": protected, "hostname": cur.Hostname}); err != nil {
				return err
			}
		}
		h, err = tx.GetHost(ctx, hostID)
		return err
	})
	return h, err
}

// normalizeAllowlist valida la forma de una entrada antes de policyguard.
func normalizeAllowlist(e shieldv1.AllowlistEntry) (domain.AllowlistRecord, error) {
	r := domain.AllowlistRecord{AllowlistEntry: shieldv1.AllowlistEntry{
		Kind:       e.Kind,
		SHA256:     strings.ToLower(strings.TrimSpace(e.SHA256)),
		Signer:     strings.TrimSpace(e.Signer),
		PathPrefix: strings.TrimSpace(e.PathPrefix),
		HostID:     domain.NormalizeID(e.HostID),
		Reason:     strings.TrimSpace(e.Reason),
		ExpiresAt:  e.ExpiresAt,
	}}
	switch r.Kind {
	case shieldv1.AllowSHA256:
		r.Signer, r.PathPrefix = "", ""
	case shieldv1.AllowSigner:
		r.SHA256 = ""
	default:
		return r, domain.Errf(domain.CodeValidation, "kind debe ser sha256 o signer (la ruta sola no se acepta)")
	}
	if r.Reason == "" || len(r.Reason) > 500 {
		return r, domain.Errf(domain.CodeValidation, "reason es obligatorio (hasta 500 caracteres)")
	}
	if len(r.Signer) > 500 || len(r.PathPrefix) > 1000 || len(r.SHA256) > 64 {
		return r, domain.Errf(domain.CodeValidation, "valores demasiado largos")
	}
	if r.HostID != "" && !domain.IsUUID(r.HostID) {
		return r, domain.Errf(domain.CodeValidation, "host_id inválido")
	}
	// Mismas reglas que el agente: se valida la entrada sola dentro de una
	// política por defecto para dar el error de la regla exacta.
	probe := shieldv1.DefaultPolicy()
	probe.Allowlist = []shieldv1.AllowlistEntry{r.AllowlistEntry}
	if vs := policyguard.Validate(probe); len(vs) > 0 {
		return r, guardrailError(vs)
	}
	return r, nil
}
