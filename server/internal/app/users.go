package app

import (
	"context"

	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// ListUsers lista los usuarios del tenant del actor.
func (s *Services) ListUsers(ctx context.Context, a Actor) ([]domain.User, error) {
	if err := require(a, domain.PermManageUsers); err != nil {
		return nil, err
	}
	var out []domain.User
	err := s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		var err error
		out, err = tx.ListUsers(ctx)
		return err
	})
	return out, err
}

// CreateUser da de alta un usuario en el tenant del actor (owner + TOTP).
func (s *Services) CreateUser(ctx context.Context, a Actor, totp, email string, role domain.Role, password string) (domain.User, error) {
	if err := require(a, domain.PermManageUsers); err != nil {
		return domain.User{}, err
	}
	email = NormalizeEmail(email)
	if !ValidEmail(email) {
		return domain.User{}, domain.Errf(domain.CodeValidation, "email inválido")
	}
	if !role.Valid() || !domain.AssignableRole(a.PlatformTenant, role) {
		return domain.User{}, domain.Errf(domain.CodeValidation, "rol %q no asignable en este tenant", role)
	}
	if err := ValidatePassword(password); err != nil {
		return domain.User{}, err
	}
	hash, err := s.Hasher.Hash(password)
	if err != nil {
		return domain.User{}, err
	}
	u := domain.User{ID: domain.NewID(), TenantID: a.TenantID, Email: email, PasswordHash: hash, Role: role, CreatedAt: s.now()}
	err = s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		if err := tx.CreateUser(ctx, u); err != nil {
			if e, ok := domain.AsError(err); ok && e.Code == domain.CodeConflict {
				return domain.Errf(domain.CodeConflict, "ya existe un usuario con ese email")
			}
			return err
		}
		if err := s.audit(ctx, tx, &a, "user_created", "user:"+u.ID, map[string]string{"email": email, "role": string(role)}); err != nil {
			return err
		}
		var err error
		u, err = tx.GetUser(ctx, u.ID)
		return err
	})
	return u, err
}

// UpdateUser cambia rol o desactiva (owner + TOTP). Nunca deja al tenant sin
// owner activo ni permite cambiarse el propio rol.
func (s *Services) UpdateUser(ctx context.Context, a Actor, totp, id string, role *domain.Role, disabled *bool) (domain.User, error) {
	if err := require(a, domain.PermManageUsers); err != nil {
		return domain.User{}, err
	}
	if !domain.IsUUID(id) {
		return domain.User{}, domain.ErrNotFound
	}
	if id == a.UserID {
		return domain.User{}, domain.Errf(domain.CodeForbidden, "no podés cambiar tu propio rol ni desactivarte")
	}
	var out domain.User
	err := s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		u, err := tx.GetUser(ctx, id)
		if err != nil {
			return err
		}
		newRole, newDisabled := u.Role, u.Disabled
		if role != nil {
			if !role.Valid() || !domain.AssignableRole(a.PlatformTenant, *role) {
				return domain.Errf(domain.CodeValidation, "rol %q no asignable en este tenant", *role)
			}
			newRole = *role
		}
		if disabled != nil {
			newDisabled = *disabled
		}
		if u.Role == domain.RoleOwner && !u.Disabled && (newRole != domain.RoleOwner || newDisabled) {
			n, err := tx.CountActiveOwners(ctx)
			if err != nil {
				return err
			}
			if n <= 1 {
				return domain.Errf(domain.CodeConflict, "el tenant no puede quedar sin un owner activo")
			}
		}
		if err := tx.UpdateUserRoleDisabled(ctx, id, newRole, newDisabled); err != nil {
			return err
		}
		if newDisabled && !u.Disabled {
			if err := tx.DeleteUserSessions(ctx, id); err != nil {
				return err
			}
		}
		if err := s.audit(ctx, tx, &a, "user_updated", "user:"+id, map[string]any{
			"email": u.Email, "role_from": string(u.Role), "role_to": string(newRole),
			"disabled_from": u.Disabled, "disabled_to": newDisabled}); err != nil {
			return err
		}
		out, err = tx.GetUser(ctx, id)
		return err
	})
	return out, err
}

// UnlockUser levanta un bloqueo antes de los 15 min (otro owner).
func (s *Services) UnlockUser(ctx context.Context, a Actor, id string) error {
	if err := require(a, domain.PermManageUsers); err != nil {
		return err
	}
	if !domain.IsUUID(id) {
		return domain.ErrNotFound
	}
	if id == a.UserID {
		return domain.Errf(domain.CodeForbidden, "el desbloqueo lo hace otro owner")
	}
	return s.Store.WithTenant(ctx, a.TenantID, func(ctx context.Context, tx ports.TenantTx) error {
		if err := tx.Unlock(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, &a, "user_unlocked", "user:"+id, nil)
	})
}

// ResetUserTOTP borra el TOTP de otro usuario (owner + TOTP) y cierra sus
// sesiones: en el próximo login tiene que enrolar de nuevo.
func (s *Services) ResetUserTOTP(ctx context.Context, a Actor, totp, id string) error {
	if err := require(a, domain.PermManageUsers); err != nil {
		return err
	}
	if !domain.IsUUID(id) {
		return domain.ErrNotFound
	}
	if id == a.UserID {
		return domain.Errf(domain.CodeForbidden, "el reset de TOTP lo hace otro owner")
	}
	return s.withStepUp(ctx, a, totp, func(ctx context.Context, tx ports.TenantTx) error {
		if err := tx.ResetTOTP(ctx, id); err != nil {
			return err
		}
		if err := tx.DeleteUserSessions(ctx, id); err != nil {
			return err
		}
		return s.audit(ctx, tx, &a, "user_totp_reset", "user:"+id, nil)
	})
}
