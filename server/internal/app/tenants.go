package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// NewTenantInput son los datos para dar de alta un tenant con su primer usuario.
type NewTenantInput struct {
	Name          string
	OwnerEmail    string
	OwnerPassword string
	Platform      bool // tenant de plataforma: su usuario es platform_admin
}

// ValidatePassword aplica la política mínima de contraseñas.
func ValidatePassword(pw string) error {
	if len(pw) < MinPasswordLen {
		return domain.Errf(domain.CodeValidation, "la contraseña debe tener al menos %d caracteres", MinPasswordLen)
	}
	if len(pw) > maxPasswordLen {
		return domain.Errf(domain.CodeValidation, "la contraseña es demasiado larga")
	}
	return nil
}

// CreateTenant da de alta un tenant: clave Ed25519 de firma, política v1
// (DefaultPolicy firmada) y el primer usuario. actor nil = CLI (bootstrap).
func (s *Services) CreateTenant(ctx context.Context, actor *Actor, in NewTenantInput) (domain.Tenant, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.OwnerEmail = NormalizeEmail(in.OwnerEmail)
	if in.Name == "" || len(in.Name) > 200 {
		return domain.Tenant{}, domain.Errf(domain.CodeValidation, "el nombre del tenant es obligatorio (hasta 200 caracteres)")
	}
	if !ValidEmail(in.OwnerEmail) {
		return domain.Tenant{}, domain.Errf(domain.CodeValidation, "email inválido")
	}
	if err := ValidatePassword(in.OwnerPassword); err != nil {
		return domain.Tenant{}, err
	}
	if actor != nil {
		if err := require(*actor, domain.PermManageTenants); err != nil {
			return domain.Tenant{}, err
		}
		in.Platform = false
	}
	hash, err := s.Hasher.Hash(in.OwnerPassword)
	if err != nil {
		return domain.Tenant{}, err
	}
	now := s.now()
	tn := domain.Tenant{ID: domain.NewID(), Name: in.Name, IsPlatform: in.Platform, Mode: shieldv1.ModeShadow, CreatedAt: now}
	role := domain.RoleOwner
	if in.Platform {
		role = domain.RolePlatformAdmin
	}
	owner := domain.User{ID: domain.NewID(), TenantID: tn.ID, Email: in.OwnerEmail, PasswordHash: hash, Role: role, CreatedAt: now}
	err = s.Store.WithTenant(ctx, tn.ID, func(ctx context.Context, tx ports.TenantTx) error {
		if err := tx.CreateTenant(ctx, tn); err != nil {
			return err
		}
		if err := tx.CreateUser(ctx, owner); err != nil {
			return err
		}
		by := "cli"
		if actor != nil {
			by = actor.Email
		}
		if err := s.auditSystem(ctx, tx, by, "tenant_created", "tenant:"+tn.ID,
			map[string]any{"name": tn.Name, "first_user": owner.Email, "role": string(role), "platform": tn.IsPlatform}); err != nil {
			return err
		}
		if tn.IsPlatform {
			return nil // el tenant de plataforma no tiene hosts ni política
		}
		if err := s.createTenantKey(ctx, tx, tn.ID); err != nil {
			return err
		}
		_, err := s.publishPolicy(ctx, tx, nil, nil, ChangePolicyBody, "versión inicial (DefaultPolicy)")
		return err
	})
	if err != nil {
		return domain.Tenant{}, err
	}
	if actor != nil {
		perr := s.Store.WithTenant(ctx, actor.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
			return s.audit(ctx, tx, actor, "tenant_created", "tenant:"+tn.ID, map[string]string{"name": tn.Name, "owner_email": owner.Email})
		})
		if perr != nil {
			s.Log.Error("no se pudo auditar el alta de tenant en la plataforma", "tenant", tn.ID, "err", perr)
		}
	}
	return tn, nil
}

// createTenantKey genera la clave Ed25519 del tenant y la guarda cifrada.
func (s *Services) createTenantKey(ctx context.Context, tx ports.TenantTx, tenantID string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	now := s.now()
	kid := domain.TenantKID(tenantID, now)
	sealed, err := s.Sealer.Seal(priv, tenantKeyAAD(tenantID, kid))
	if err != nil {
		return err
	}
	if err := tx.InsertTenantKey(ctx, domain.TenantKey{TenantID: tenantID, KID: kid, PublicKey: pub, PrivateKeyEnc: sealed, Active: true, CreatedAt: now}); err != nil {
		return err
	}
	return s.auditSystem(ctx, tx, "system", "tenant_key_created", "kid:"+kid, nil)
}

// ListTenants devuelve los tenants de clientes (solo platform_admin). Usa la
// función SECURITY DEFINER que devuelve ids y lee cada uno en su contexto.
func (s *Services) ListTenants(ctx context.Context, a Actor) ([]domain.Tenant, error) {
	if err := require(a, domain.PermManageTenants); err != nil {
		return nil, err
	}
	ids, err := s.Store.TenantIDs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.Tenant, 0, len(ids))
	for _, id := range ids {
		err := s.Store.WithTenant(ctx, id, func(ctx context.Context, tx ports.TenantTx) error {
			tn, err := tx.GetTenant(ctx)
			if err != nil {
				return err
			}
			if !tn.IsPlatform {
				out = append(out, tn)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CreateTenantWeb es el alta desde la API (platform_admin + TOTP).
func (s *Services) CreateTenantWeb(ctx context.Context, a Actor, totp string, in NewTenantInput) (domain.Tenant, error) {
	if err := require(a, domain.PermManageTenants); err != nil {
		return domain.Tenant{}, err
	}
	// La re-autenticación se verifica y consume antes del alta (que corre en
	// la transacción del tenant nuevo).
	if err := s.withStepUp(ctx, a, totp, func(context.Context, ports.TenantTx) error { return nil }); err != nil {
		return domain.Tenant{}, err
	}
	return s.CreateTenant(ctx, &a, in)
}

// BootstrapPlatform crea el tenant de plataforma con su platform_admin.
func (s *Services) BootstrapPlatform(ctx context.Context, email, password string) (domain.Tenant, error) {
	if _, err := s.Store.PlatformTenantID(ctx); err == nil {
		return domain.Tenant{}, domain.Errf(domain.CodeConflict, "el tenant de plataforma ya existe")
	} else if !domain.IsNotFound(err) {
		return domain.Tenant{}, err
	}
	return s.CreateTenant(ctx, nil, NewTenantInput{Name: "Plataforma", OwnerEmail: email, OwnerPassword: password, Platform: true})
}
