package app

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/adapters/fake"
	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

func sigEvent(i int) shieldv1.AgentEvent {
	return shieldv1.AgentEvent{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Kind: shieldv1.EventSignal, TS: t0,
		Signal: &shieldv1.Signal{ID: fmt.Sprint(i), TS: t0, Type: shieldv1.SigMassFileModification}}
}

func drain(t *testing.T, h *harness, a *Agent) {
	t.Helper()
	if err := a.FlushOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.cp.Set(func(c *fake.ControlPlane) { c.Received, c.Batches = nil, nil })
}

// Servidor caído (503): la cola se conserva entera; al volver se entrega en
// lotes de ≤ 500, en orden y sin duplicados (tasks 1.4.3 / 1.8.1).
func TestOutboxKeepsQueueOn503(t *testing.T) {
	h := newHarness(t)
	a := h.prepared(Config{}, nil)
	drain(t, h, a)
	for i := 1; i <= 1200; i++ {
		if err := h.db.Enqueue(sigEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
	h.cp.Set(func(c *fake.ControlPlane) { c.FailEvents = &ports.StatusError{Status: 503, Message: "mantenimiento"} })
	if err := a.FlushOutbox(context.Background()); err == nil {
		t.Fatal("con 503 debía fallar")
	}
	if n, _ := h.db.OutboxLen(); n != 1200 {
		t.Fatalf("la cola debía quedar intacta: %d", n)
	}
	h.cp.Set(func(c *fake.ControlPlane) { c.FailEvents = nil })
	if err := a.FlushOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs, _ := h.cp.Snapshot()
	if len(evs) != 1200 || h.cp.Duplicates != 0 || fmt.Sprint(h.cp.Batches) != "[500 500 200]" {
		t.Fatalf("recibidos %d, duplicados %d, lotes %v", len(evs), h.cp.Duplicates, h.cp.Batches)
	}
	for i, e := range evs {
		if e.ID != sigEvent(i+1).ID {
			t.Fatalf("orden roto en %d: %s", i, e.ID)
		}
	}
	if n, _ := h.db.OutboxLen(); n != 0 {
		t.Fatalf("quedaron %d", n)
	}
}

// Corte a mitad de camino: el primer lote entra, el segundo falla. Al
// reintentar no se reenvía lo ya confirmado.
func TestOutboxPartialFailure(t *testing.T) {
	h := newHarness(t)
	a := h.prepared(Config{}, nil)
	drain(t, h, a)
	for i := 1; i <= 700; i++ {
		_ = h.db.Enqueue(sigEvent(i))
	}
	calls := 0
	h.cp.Set(func(c *fake.ControlPlane) {
		c.OnEventBatch = func(shieldv1.EventBatch) error {
			calls++
			if calls == 2 {
				return errors.New("conexión reiniciada")
			}
			return nil
		}
	})
	if err := a.FlushOutbox(context.Background()); err == nil {
		t.Fatal("el segundo lote debía fallar")
	}
	if n, _ := h.db.OutboxLen(); n != 200 {
		t.Fatalf("debían quedar 200, quedan %d", n)
	}
	if err := a.FlushOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs, _ := h.cp.Snapshot()
	if len(evs) != 700 || h.cp.Duplicates != 0 {
		t.Fatalf("recibidos %d duplicados %d", len(evs), h.cp.Duplicates)
	}
}

// Un evento que el servidor rechaza por contenido (422) se aísla, se
// descarta con auditoría local y no frena al resto.
func TestOutboxPoisonEventIsolated(t *testing.T) {
	h := newHarness(t)
	a := h.prepared(Config{}, nil)
	drain(t, h, a)
	for i := 1; i <= 10; i++ {
		_ = h.db.Enqueue(sigEvent(i))
	}
	poison := sigEvent(7).ID
	h.cp.Set(func(c *fake.ControlPlane) {
		c.OnEventBatch = func(b shieldv1.EventBatch) error {
			for _, e := range b.Events {
				if e.ID == poison {
					return &ports.StatusError{Status: 422, Code: "invalid_event", Message: "evento inválido"}
				}
			}
			return nil
		}
	})
	if err := a.FlushOutbox(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs, _ := h.cp.Snapshot()
	if len(evs) != 9 {
		t.Fatalf("debían llegar 9, llegaron %d", len(evs))
	}
	for _, e := range evs {
		if e.ID == poison {
			t.Fatal("el evento envenenado no debía llegar")
		}
	}
	if n, _ := h.db.OutboxLen(); n != 0 {
		t.Fatalf("quedaron %d", n)
	}
	if countKind(h.auditKinds(), "outbox_event_dropped") != 1 {
		t.Fatalf("falta la auditoría local: %v", h.auditKinds())
	}
}

// Heartbeat -> política nueva (con reloj corregido por server_time),
// rechazo por guardrail y por firma conservando la vigente, reducción
// auditada, y la caché se re-verifica al reiniciar (tasks 1.5b.1, 1.4.6).
func TestHeartbeatPolicyFlow(t *testing.T) {
	h := newHarness(t)
	a := h.prepared(Config{}, nil)
	ctx := context.Background()
	if a.Policy().AppliedSeq() != 1 || a.Policy().UsingDefault() {
		t.Fatal("al arrancar debía regir la política cacheada del enrolamiento")
	}

	// El reloj local está 10 min atrasado: el sobre "del futuro" se acepta
	// gracias a la corrección con server_time.
	server := h.clock.Now().Add(10 * time.Minute)
	h.cp.Set(func(c *fake.ControlPlane) {
		c.HBResponse = shieldv1.HeartbeatResponse{ServerTime: server, PolicySeq: 5}
		c.Policy = h.tenant.policy(t, policyV(5), 5, server)
	})
	a.HeartbeatOnce(ctx)
	if off := a.Policy().ClockOffset(); off < 9*time.Minute || off > 11*time.Minute {
		t.Fatalf("offset %s", off)
	}
	if a.Policy().AppliedSeq() != 5 || a.Policy().Current().Version != 5 {
		t.Fatalf("debía aplicar v5: seq %d", a.Policy().AppliedSeq())
	}
	_, hbs := h.cp.Snapshot()
	if hbs[0].PolicySeqApplied != 1 || hbs[0].ModeEffective != shieldv1.ModeShadow {
		t.Fatalf("heartbeat: %+v", hbs[0])
	}

	// Firma válida pero viola un guardrail: se conserva v5 y no se vuelve a pedir.
	bad := policyV(6)
	bad.Thresholds.Critical = 40
	h.cp.Set(func(c *fake.ControlPlane) {
		c.HBResponse.PolicySeq = 6
		c.Policy = h.tenant.policy(t, bad, 6, server)
	})
	a.HeartbeatOnce(ctx)
	a.HeartbeatOnce(ctx)
	if a.Policy().Current().Version != 5 || h.cp.PolicyFetch != 2 {
		t.Fatalf("vigente v%d, pedidos %d", a.Policy().Current().Version, h.cp.PolicyFetch)
	}

	// Firma de otra clave.
	h.cp.Set(func(c *fake.ControlPlane) {
		c.HBResponse.PolicySeq = 7
		c.Policy = newTenant(t).policy(t, policyV(7), 7, server)
	})
	a.HeartbeatOnce(ctx)
	if a.Policy().Current().Version != 5 {
		t.Fatal("una firma inválida no cambia la política")
	}

	// Reducción de protección válida: se aplica y queda auditada aparte.
	red := policyV(8)
	red.Allowlist = []shieldv1.AllowlistEntry{{ID: "veeam", Kind: shieldv1.AllowSigner, Signer: "CN=Veeam Software Group GmbH",
		PathPrefix: `C:\Program Files\Veeam`, Reason: "backup nocturno"}}
	red.Change = &shieldv1.PolicyChange{RequestedBy: "ana@cliente", ApprovedBy: "beto@cliente"}
	h.cp.Set(func(c *fake.ControlPlane) {
		c.HBResponse.PolicySeq = 8
		c.Policy = h.tenant.policy(t, red, 8, server)
	})
	a.HeartbeatOnce(ctx)
	if a.Policy().AppliedSeq() != 8 {
		t.Fatal("debía aplicar la v8")
	}
	ks := h.auditKinds()
	for k, want := range map[shieldv1.AuditKind]int{
		shieldv1.AuditPolicyApplied:           3, // enroll v1, v5, v8
		shieldv1.AuditPolicyRejectedGuardrail: 1,
		shieldv1.AuditPolicyRejectedSignature: 1,
		shieldv1.AuditPolicyReductionApplied:  1,
	} {
		if got := countKind(ks, k); got != want {
			t.Errorf("%s: %d, esperaba %d (%v)", k, got, want, ks)
		}
	}
	// Las auditorías también viajan al servidor por el outbox.
	if err := a.FlushOutbox(ctx); err != nil {
		t.Fatal(err)
	}
	evs, _ := h.cp.Snapshot()
	sent := 0
	for _, e := range evs {
		if e.Kind == shieldv1.EventAudit && e.Audit.Kind == shieldv1.AuditPolicyRejectedGuardrail {
			sent++
		}
	}
	if sent != 1 {
		t.Fatal("el rechazo por guardrail debe reportarse al servidor")
	}

	// Reinicio: la caché (v8) se re-verifica y se carga; un replay del
	// mismo seq ya no se acepta.
	b := h.prepared(Config{}, nil)
	if b.Policy().AppliedSeq() != 8 || b.Policy().UsingDefault() {
		t.Fatalf("tras reiniciar: seq %d", b.Policy().AppliedSeq())
	}
	if r := b.Policy().Apply(h.tenant.policy(t, policyV(5), 5, server), "test"); r.Accepted {
		t.Fatal("una política vieja (seq 5 tras 8) no se acepta")
	}
}

func TestCorruptPolicyCacheFallsBackToShadowDefaults(t *testing.T) {
	h := newHarness(t)
	rec, _, _ := h.db.LoadPolicy()
	rec.Envelope.Payload = rec.Envelope.Payload[:len(rec.Envelope.Payload)-10] + "QUJDREVGRw=="
	if err := h.db.SavePolicy(rec); err != nil {
		t.Fatal(err)
	}
	a := h.prepared(Config{}, nil)
	p := a.Policy().Current()
	if !a.Policy().UsingDefault() || p.Version != shieldv1.DefaultPolicy().Version ||
		domain.EffectiveMode(p, domain.KillSwitch{}) != shieldv1.ModeShadow {
		t.Fatalf("con la caché corrupta debía usar los defaults en sombra: %+v", p)
	}
	if countKind(h.auditKinds(), shieldv1.AuditPolicyRejectedSignature) != 1 {
		t.Fatalf("falta auditar la caché inválida: %v", h.auditKinds())
	}
	// Y pide la política al servidor en el próximo heartbeat.
	if !a.Policy().ShouldFetch(1) {
		t.Fatal("debía volver a pedir la política")
	}
}

// E1 no tiene ejecutor: todo comando se verifica, se rechaza y se audita una
// sola vez; un kind desconocido ("update") también (§18.6).
func TestCommandsRejectedInE1(t *testing.T) {
	h := newHarness(t)
	a := h.prepared(Config{}, nil)
	now := h.clock.Now()
	h.cp.Set(func(c *fake.ControlPlane) {
		c.HBResponse = shieldv1.HeartbeatResponse{PolicySeq: 1, PendingCmds: 3}
		c.Commands = []shieldv1.SignedEnvelope{
			h.tenant.command(t, shieldv1.KindCommand, "isolate", 1, now),
			h.tenant.command(t, "update", "update", 2, now),
			newTenant(t).command(t, shieldv1.KindCommand, "kill", 3, now),
		}
	})
	a.HeartbeatOnce(context.Background())
	a.HeartbeatOnce(context.Background())
	recs, _ := h.db.AuditRecords()
	var got []string
	for _, r := range recs {
		if r.Entry.Kind == domain.AuditCommandRejected {
			got = append(got, r.Entry.Detail["kind"]+"/"+r.Entry.Detail["type"])
		}
	}
	if len(got) != 3 {
		t.Fatalf("esperaba 3 comandos rechazados (una vez cada uno), hubo %v", got)
	}
	if got[0] != "command/isolate" || got[1] != "update/" {
		t.Fatalf("detalle: %v", got)
	}
}

// Renovación a los 2/3 de la vida con clave NUEVA; un certificado que no
// corresponde a la clave nueva se rechaza sin tocar la identidad.
func TestCertRenewal(t *testing.T) {
	h := newHarness(t)
	a := h.prepared(Config{}, nil)
	ctx := context.Background()
	oldLeaf := ParseLeaf(h.id.CertPEM)
	oldKeyBlob := h.id.KeyBlob

	if err := a.RenewIfDue(ctx); err != nil || h.cp.Renewals != 0 {
		t.Fatalf("antes de los 2/3 no se renueva: %v %d", err, h.cp.Renewals)
	}
	h.clock.Set(RenewDue(oldLeaf).Add(time.Minute))

	// Respuesta con un certificado de otra clave: se rechaza.
	h.cp.Set(func(c *fake.ControlPlane) {
		c.RenewFunc = func(shieldv1.CertRenewRequest) (shieldv1.CertRenewResponse, error) {
			_, otherCSR, _ := NewKeyAndCSR("x")
			now := h.clock.Now()
			return shieldv1.CertRenewResponse{CertPEM: h.ca.issue(t, otherCSR, "t1", "a1", now, now.Add(90*24*time.Hour)), CAChainPEM: h.ca.pem}, nil
		}
	})
	if err := a.RenewIfDue(ctx); err == nil {
		t.Fatal("un certificado de otra clave debía rechazarse")
	}
	if id, _, _ := h.db.LoadIdentity(); string(id.KeyBlob) != string(oldKeyBlob) {
		t.Fatal("la identidad no debía cambiar")
	}

	var csrSeen string
	h.cp.Set(func(c *fake.ControlPlane) {
		c.RenewFunc = func(req shieldv1.CertRenewRequest) (shieldv1.CertRenewResponse, error) {
			csrSeen = req.CSRPEM
			now := h.clock.Now()
			return shieldv1.CertRenewResponse{CertPEM: h.ca.issue(t, req.CSRPEM, "t1", "a1", now.Add(-time.Minute), now.Add(90*24*time.Hour)), CAChainPEM: h.ca.pem}, nil
		}
	})
	certSetBefore := h.cp.CertSet
	if err := a.RenewIfDue(ctx); err != nil {
		t.Fatal(err)
	}
	id, _, _ := h.db.LoadIdentity()
	newLeaf := ParseLeaf(id.CertPEM)
	if csrSeen == "" || !newLeaf.NotAfter.After(oldLeaf.NotAfter) || string(id.KeyBlob) == string(oldKeyBlob) {
		t.Fatal("la identidad debía actualizarse con certificado y clave nuevos")
	}
	if newLeaf.PublicKey.(*ecdsa.PublicKey).Equal(oldLeaf.PublicKey) {
		t.Fatal("la renovación debe usar una clave NUEVA")
	}
	if h.cp.CertSet != certSetBefore+1 {
		t.Fatal("el canal debía cambiar al certificado nuevo")
	}
	if id.ServerIPs == nil || id.TenantKeys == nil {
		t.Fatal("la renovación no debe perder datos de la identidad")
	}
	// Recién renovado: no vuelve a renovar.
	if err := a.RenewIfDue(ctx); err != nil || h.cp.Renewals != 2 {
		t.Fatalf("no debía renovar de nuevo: %v %d", err, h.cp.Renewals)
	}
}
