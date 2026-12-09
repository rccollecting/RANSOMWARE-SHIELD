package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/domain"
	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// Settings son los parámetros de negocio que salen de la configuración.
type Settings struct {
	Dev              bool
	HeartbeatSeconds int
	PublicIPs        []string
	AgentsURL        string
}

// Heartbeat devuelve el intervalo de heartbeat.
func (s Settings) Heartbeat() time.Duration { return time.Duration(s.HeartbeatSeconds) * time.Second }

// Services agrupa los casos de uso. Es seguro para uso concurrente.
type Services struct {
	Settings      Settings
	Store         ports.Store
	Clock         ports.Clock
	Sealer        ports.Sealer
	Hasher        ports.PasswordHasher
	CA            ports.CertAuthority // nil si la PKI no está inicializada
	Log           *slog.Logger
	LoginLimiter  *RateLimiter // 10 intentos por minuto por IP
	EnrollLimiter *RateLimiter
	Gate          ChangeGate

	rejectOnce    sync.Once
	rejectLimiter *RateLimiter
}

// NewServices arma los servicios con límites por defecto.
func NewServices(set Settings, store ports.Store, clock ports.Clock, sealer ports.Sealer, hasher ports.PasswordHasher, ca ports.CertAuthority, log *slog.Logger) *Services {
	if clock == nil {
		clock = ports.SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Services{
		Settings:      set,
		Store:         store,
		Clock:         clock,
		Sealer:        sealer,
		Hasher:        hasher,
		CA:            ca,
		Log:           log,
		LoginLimiter:  NewRateLimiter(LoginAttemptsPerMinute, time.Minute, clock),
		EnrollLimiter: NewRateLimiter(30, time.Minute, clock),
		Gate:          SinglePersonGate{},
	}
}

func (s *Services) now() time.Time { return s.Clock.Now().UTC() }

// Actor es el usuario autenticado que hace la solicitud.
type Actor struct {
	UserID         string
	TenantID       string
	TenantName     string
	PlatformTenant bool
	Email          string
	Role           domain.Role
	IP             string
	SessionID      string
}

// require devuelve 403 si el actor no tiene el permiso.
func require(a Actor, p domain.Permission) error {
	if !domain.Can(a.Role, p) {
		return domain.ErrForbidden
	}
	return nil
}

// audit agrega una entrada a la cadena del tenant de tx (misma transacción
// que la acción: si la acción se deshace, la entrada también).
func (s *Services) audit(ctx context.Context, tx ports.TenantTx, a *Actor, action, target string, payload any) error {
	b := []byte("{}")
	if payload != nil {
		var err error
		if b, err = json.Marshal(payload); err != nil {
			return err
		}
	}
	e := domain.AuditEntry{TS: s.now(), Action: action, Target: target, Payload: b}
	if a != nil {
		e.ActorID, e.Actor, e.SourceIP = a.UserID, a.Email, a.IP
	}
	_, err := tx.AppendAudit(ctx, e)
	return err
}

// auditSystem audita una acción sin usuario (agente, worker, CLI).
func (s *Services) auditSystem(ctx context.Context, tx ports.TenantTx, actor, action, target string, payload any) error {
	b := []byte("{}")
	if payload != nil {
		var err error
		if b, err = json.Marshal(payload); err != nil {
			return err
		}
	}
	_, err := tx.AppendAudit(ctx, domain.AuditEntry{TS: s.now(), Actor: actor, Action: action, Target: target, Payload: b})
	return err
}

// auditPlatform registra un evento sin tenant conocido en la cadena del
// tenant de plataforma (si existe). Nunca falla la acción.
func (s *Services) auditPlatform(ctx context.Context, actor, action, target, ip string, payload any) {
	pid, err := s.Store.PlatformTenantID(ctx)
	if err != nil {
		return
	}
	b, _ := json.Marshal(payload)
	err = s.Store.WithTenant(ctx, pid, func(ctx context.Context, tx ports.TenantTx) error {
		_, err := tx.AppendAudit(ctx, domain.AuditEntry{TS: s.now(), Actor: actor, Action: action, Target: target, SourceIP: ip, Payload: b})
		return err
	})
	if err != nil {
		s.Log.Warn("no se pudo auditar en el tenant de plataforma", "accion", action, "err", err)
	}
}

// randomToken devuelve un token de 32 bytes en base64url y su hash SHA-256.
func randomToken(prefix string) (token string, hash []byte) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("sin entropía del sistema: " + err.Error())
	}
	token = prefix + base64.RawURLEncoding.EncodeToString(b[:])
	return token, HashToken(token)
}

// HashToken es el hash con el que se guardan cookies y tokens.
func HashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
