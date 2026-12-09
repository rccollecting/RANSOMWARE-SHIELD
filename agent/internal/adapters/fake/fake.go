// Package fake tiene dobles en memoria de los puertos del agente para tests
// del pipeline en cualquier SO (design §14).
package fake

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// ---------------------------------------------------------------- reloj

// Clock es un reloj manual.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock arranca en t.
func NewClock(t time.Time) *Clock { return &Clock{now: t} }

// Now devuelve la hora fijada.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance mueve el reloj.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// Set fija la hora.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t
	c.mu.Unlock()
}

// ------------------------------------------------------------- protector

// Protector "cifra" con XOR y un prefijo: alcanza para probar que nunca se
// guarda el secreto en claro. NO es criptografía.
type Protector struct{}

var protectorMagic = []byte("FAKEDPAPI:")

// Protect implementa ports.SecretProtector.
func (Protector) Protect(plain []byte) ([]byte, error) {
	out := append([]byte(nil), protectorMagic...)
	for _, b := range plain {
		out = append(out, b^0xA5)
	}
	return out, nil
}

// Unprotect implementa ports.SecretProtector.
func (Protector) Unprotect(blob []byte) ([]byte, error) {
	if len(blob) < len(protectorMagic) || string(blob[:len(protectorMagic)]) != string(protectorMagic) {
		return nil, errors.New("blob no protegido por el fake")
	}
	out := make([]byte, 0, len(blob)-len(protectorMagic))
	for _, b := range blob[len(protectorMagic):] {
		out = append(out, b^0xA5)
	}
	return out, nil
}

// ---------------------------------------------------------------- sensor

// Source es un sensor que emite lo que se le manda por Emit.
type Source struct {
	SourceName string
	mu         sync.Mutex
	status     string
	ch         chan shieldv1.Signal
	runErr     error
}

// NewSource arma un sensor fake.
func NewSource(name string) *Source {
	return &Source{SourceName: name, status: "ok", ch: make(chan shieldv1.Signal, 1024)}
}

// Name implementa ports.SignalSource.
func (s *Source) Name() string { return s.SourceName }

// Status implementa ports.SignalSource.
func (s *Source) Status() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// SetStatus cambia el estado informado.
func (s *Source) SetStatus(st string) {
	s.mu.Lock()
	s.status = st
	s.mu.Unlock()
}

// FailWith hace que Run termine con err.
func (s *Source) FailWith(err error) {
	s.mu.Lock()
	s.runErr = err
	s.mu.Unlock()
	s.ch <- shieldv1.Signal{Type: "__fail__"}
}

// Emit manda una señal cruda.
func (s *Source) Emit(sig shieldv1.Signal) { s.ch <- sig }

// Run implementa ports.SignalSource.
func (s *Source) Run(ctx context.Context, out chan<- shieldv1.Signal) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case sig := <-s.ch:
			if sig.Type == "__fail__" {
				s.mu.Lock()
				err := s.runErr
				s.mu.Unlock()
				return err
			}
			select {
			case out <- sig:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

// Enricher completa imagen, hash y firmante desde una tabla por PID.
type Enricher struct {
	ByPID map[uint32]shieldv1.Signal
}

// Enrich implementa ports.Enricher.
func (e *Enricher) Enrich(_ context.Context, s *shieldv1.Signal) {
	if v, ok := e.ByPID[s.PID]; ok {
		if s.Image == "" {
			s.Image = v.Image
		}
		if s.ImageSHA256 == "" {
			s.ImageSHA256 = v.ImageSHA256
		}
		if s.Signer == "" {
			s.Signer = v.Signer
		}
	}
}

// ---------------------------------------------------------- plano control

// ControlPlane es un servidor en memoria. Fail* simula errores.
type ControlPlane struct {
	mu sync.Mutex

	Heartbeats   []shieldv1.HeartbeatRequest
	HBResponse   shieldv1.HeartbeatResponse
	Received     []shieldv1.AgentEvent
	Batches      []int
	seen         map[string]bool
	Duplicates   int
	Policy       shieldv1.SignedEnvelope
	PolicyFetch  int
	Commands     []shieldv1.SignedEnvelope
	RenewFunc    func(shieldv1.CertRenewRequest) (shieldv1.CertRenewResponse, error)
	Renewals     int
	CertSet      int
	FailEvents   error
	FailHB       error
	OnEventBatch func(shieldv1.EventBatch) error
}

var _ ports.ControlPlane = (*ControlPlane)(nil)

// NewControlPlane arma el fake.
func NewControlPlane() *ControlPlane { return &ControlPlane{seen: map[string]bool{}} }

// Heartbeat implementa ports.ControlPlane.
func (c *ControlPlane) Heartbeat(_ context.Context, req shieldv1.HeartbeatRequest) (shieldv1.HeartbeatResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.FailHB != nil {
		return shieldv1.HeartbeatResponse{}, c.FailHB
	}
	c.Heartbeats = append(c.Heartbeats, req)
	return c.HBResponse, nil
}

// SendEvents implementa ports.ControlPlane: deduplica por id.
func (c *ControlPlane) SendEvents(_ context.Context, b shieldv1.EventBatch) (shieldv1.EventBatchResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.FailEvents != nil {
		return shieldv1.EventBatchResult{}, c.FailEvents
	}
	if c.OnEventBatch != nil {
		if err := c.OnEventBatch(b); err != nil {
			return shieldv1.EventBatchResult{}, err
		}
	}
	var r shieldv1.EventBatchResult
	c.Batches = append(c.Batches, len(b.Events))
	for _, e := range b.Events {
		if c.seen[e.ID] {
			r.Duplicates++
			c.Duplicates++
			continue
		}
		c.seen[e.ID] = true
		c.Received = append(c.Received, e)
		r.Accepted++
	}
	return r, nil
}

// FetchPolicy implementa ports.ControlPlane.
func (c *ControlPlane) FetchPolicy(context.Context) (shieldv1.SignedEnvelope, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.PolicyFetch++
	return c.Policy, nil
}

// FetchCommands implementa ports.ControlPlane.
func (c *ControlPlane) FetchCommands(context.Context) ([]shieldv1.SignedEnvelope, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]shieldv1.SignedEnvelope(nil), c.Commands...), nil
}

// RenewCert implementa ports.ControlPlane.
func (c *ControlPlane) RenewCert(_ context.Context, req shieldv1.CertRenewRequest) (shieldv1.CertRenewResponse, error) {
	c.mu.Lock()
	fn := c.RenewFunc
	c.Renewals++
	c.mu.Unlock()
	if fn == nil {
		return shieldv1.CertRenewResponse{}, errors.New("renovación no configurada en el fake")
	}
	return fn(req)
}

// SetClientCertificate implementa ports.ControlPlane.
func (c *ControlPlane) SetClientCertificate(tls.Certificate) {
	c.mu.Lock()
	c.CertSet++
	c.mu.Unlock()
}

// Snapshot devuelve copias seguras de lo recibido.
func (c *ControlPlane) Snapshot() (events []shieldv1.AgentEvent, hbs []shieldv1.HeartbeatRequest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]shieldv1.AgentEvent(nil), c.Received...), append([]shieldv1.HeartbeatRequest(nil), c.Heartbeats...)
}

// Set ejecuta fn con el lock tomado (para cambiar campos en un test).
func (c *ControlPlane) Set(fn func(c *ControlPlane)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn(c)
}

// ------------------------------------------------------------- servicios

// Services simula el SCM.
type Services struct {
	mu     sync.Mutex
	States map[string]string
	Starts []string
}

// NewServices arma el fake con estados iniciales.
func NewServices(states map[string]string) *Services { return &Services{States: states} }

// State implementa ports.ServiceController.
func (s *Services) State(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.States[name]
	if !ok {
		return "missing", nil
	}
	return st, nil
}

// Start implementa ports.ServiceController.
func (s *Services) Start(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Starts = append(s.Starts, name)
	if _, ok := s.States[name]; !ok {
		return errors.New("el servicio no existe")
	}
	s.States[name] = "running"
	return nil
}

// SetState cambia el estado de un servicio.
func (s *Services) SetState(name, st string) {
	s.mu.Lock()
	s.States[name] = st
	s.mu.Unlock()
}

// StartCount devuelve cuántas veces se arrancó name.
func (s *Services) StartCount(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, x := range s.Starts {
		if x == name {
			n++
		}
	}
	return n
}

// TamperLog es un buzón en memoria.
type TamperLog struct {
	mu  sync.Mutex
	evs []ports.TamperEvent
}

// Record implementa ports.TamperRecorder.
func (t *TamperLog) Record(ev ports.TamperEvent) error {
	t.mu.Lock()
	t.evs = append(t.evs, ev)
	t.mu.Unlock()
	return nil
}

// Drain implementa ports.TamperInbox.
func (t *TamperLog) Drain() ([]ports.TamperEvent, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.evs
	t.evs = nil
	return out, nil
}
