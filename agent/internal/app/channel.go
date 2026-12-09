package app

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"time"

	"github.com/rccollecting/ransomware-shield/agent/internal/domain"
	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
	"github.com/rccollecting/ransomware-shield/contracts/policyguard"
)

// ----------------------------------------------------------------- outbox

// senderLoop vacía el outbox en lotes de hasta 500, en orden. Si el
// servidor no responde o devuelve error (503 incluido) la cola se conserva
// y se reintenta con backoff exponencial con jitter.
func (a *Agent) senderLoop(ctx context.Context) {
	var backoff time.Duration
	timer := time.NewTimer(0)
	defer timer.Stop()
	var notBefore time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-a.wake:
			if time.Now().Before(notBefore) {
				continue // en backoff: el timer ya está armado
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		if err := a.FlushOutbox(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			backoff = nextBackoff(backoff, a.cfg.MaxBackoff)
			notBefore = time.Now().Add(backoff)
			a.log.Warn("no se pudo enviar el outbox: se conserva la cola", "err", err, "reintento_en", backoff)
			timer.Reset(backoff)
			continue
		}
		backoff, notBefore = 0, time.Time{}
		timer.Reset(a.cfg.SendInterval)
	}
}

func nextBackoff(cur, max time.Duration) time.Duration {
	if cur <= 0 {
		cur = time.Second
	} else {
		cur *= 2
	}
	if cur > max {
		cur = max
	}
	// jitter de ±20 %
	j := time.Duration(float64(cur) * (0.8 + 0.4*rand.Float64())) // #nosec G404 -- jitter, no criptografía
	if j > max {
		j = max
	}
	return j
}

// FlushOutbox manda todo lo pendiente. Devuelve error al primer lote que
// no se pudo entregar (la cola queda intacta desde ese lote).
func (a *Agent) FlushOutbox(ctx context.Context) error {
	if a.cp == nil {
		return errors.New("sin canal con el servidor")
	}
	for {
		items, err := a.d.Store.PeekOutbox(a.cfg.BatchSize)
		if err != nil {
			return err
		}
		if len(items) == 0 {
			return nil
		}
		if err := a.sendItems(ctx, items); err != nil {
			return err
		}
	}
}

// sendItems manda un lote. Si el servidor rechaza el contenido (400/413/422)
// se parte el lote para aislar el evento envenenado, que se descarta y queda
// en la auditoría local: así un evento malo no frena la cola para siempre.
func (a *Agent) sendItems(ctx context.Context, items []ports.OutboxItem) error {
	batch := shieldv1.EventBatch{Events: make([]shieldv1.AgentEvent, len(items))}
	keys := make([]uint64, len(items))
	for i, it := range items {
		batch.Events[i], keys[i] = it.Event, it.Key
	}
	res, err := a.cp.SendEvents(ctx, batch)
	if err != nil {
		var se *ports.StatusError
		if !errors.As(err, &se) || !se.Poison() {
			return err
		}
		if len(items) == 1 {
			ev := items[0].Event
			a.log.Error("el servidor rechazó un evento: se descarta", "id", ev.ID, "kind", ev.Kind, "err", err)
			a.audit.RecordLocal(shieldv1.AuditEntry{Kind: "outbox_event_dropped",
				Message: "evento rechazado por el servidor y descartado del outbox",
				Detail:  map[string]string{"event_id": ev.ID, "event_kind": string(ev.Kind), "error": err.Error()}})
			return a.d.Store.AckOutbox(keys)
		}
		mid := len(items) / 2
		if err := a.sendItems(ctx, items[:mid]); err != nil {
			return err
		}
		return a.sendItems(ctx, items[mid:])
	}
	if res.Rejected > 0 {
		a.log.Warn("el servidor rechazó eventos del lote", "rejected", res.Rejected, "accepted", res.Accepted)
	}
	return a.d.Store.AckOutbox(keys)
}

// -------------------------------------------------------------- heartbeat

func (a *Agent) heartbeatLoop(ctx context.Context) {
	for {
		a.HeartbeatOnce(ctx)
		every := time.Duration(clampHeartbeat(a.policy.Current().HeartbeatSeconds)) * time.Second
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func clampHeartbeat(s int) int {
	if s < policyguard.HeartbeatMinSec {
		return 15
	}
	if s > policyguard.HeartbeatMaxSec {
		return policyguard.HeartbeatMaxSec
	}
	return s
}

// HeartbeatOnce manda un heartbeat y actúa sobre la respuesta: corrige el
// reloj con server_time, pide la política si el servidor tiene un seq
// mayor al aplicado y revisa comandos pendientes (E1: se rechazan todos).
func (a *Agent) HeartbeatOnce(ctx context.Context) {
	if a.cp == nil {
		return
	}
	snap := a.Snapshot()
	p := a.policy.Current()
	sensors := snap.Sensors
	if sensors == nil {
		sensors = map[string]string{}
	}
	skipped := snap.SkippedCanaries
	if skipped == nil {
		skipped = []string{}
	}
	req := shieldv1.HeartbeatRequest{
		AgentVersion:           a.cfg.Version,
		Hostname:               a.d.Host.Hostname,
		OSVersion:              a.d.Host.OSVersion,
		PolicyVersionApplied:   p.Version,
		PolicySeqApplied:       a.policy.AppliedSeq(),
		KillswitchEpochApplied: p.KillswitchEpoch,
		ModeEffective:          domain.EffectiveMode(p, domain.KillSwitch{}),
		IsolationState:         shieldv1.IsolationNone,
		Score:                  snap.Score,
		Level:                  snap.Level,
		MaxScore24h:            snap.MaxScore24h,
		Sensors:                sensors,
		SkippedCanaryLocations: skipped,
		OutboxPending:          snap.OutboxPending,
	}
	sent := a.d.Clock.Now()
	resp, err := a.cp.Heartbeat(ctx, req)
	recv := a.d.Clock.Now()
	if err != nil {
		a.stMu.Lock()
		a.snap.LastHeartbeatError = err.Error()
		a.stMu.Unlock()
		a.log.Warn("heartbeat fallido", "err", err)
		return
	}
	if !resp.ServerTime.IsZero() {
		mid := sent.Add(recv.Sub(sent) / 2)
		off := resp.ServerTime.Sub(mid)
		if off > domain.EnvelopeClockSkew || off < -domain.EnvelopeClockSkew {
			a.log.Warn("el reloj local difiere del servidor", "offset", off)
		}
		a.policy.SetClockOffset(off)
	}
	a.stMu.Lock()
	a.snap.LastHeartbeat, a.snap.LastHeartbeatError = recv, ""
	a.stMu.Unlock()
	_ = a.d.Store.PutState(stateLastHeartbeat, recv)
	a.updateServerIPs(resp.ServerIPs)

	if a.policy.ShouldFetch(resp.PolicySeq) {
		a.fetchPolicy(ctx, resp.PolicySeq)
	}
	if resp.PendingCmds > 0 {
		a.handleCommands(ctx)
	}
}

func (a *Agent) fetchPolicy(ctx context.Context, announced int64) {
	env, err := a.cp.FetchPolicy(ctx)
	if err != nil {
		a.log.Warn("no se pudo pedir la política", "err", err)
		return
	}
	res := a.policy.Apply(env, "heartbeat")
	if !res.Accepted {
		a.policy.MarkRejected(announced)
		a.log.Warn("política rechazada: se conserva la vigente", "reject", res.Reject, "err", res.Err)
		return
	}
	a.log.Info("política aplicada", "version", res.Policy.Version, "seq", res.Payload.Seq,
		"reducciones", len(res.Reductions))
}

// updateServerIPs guarda las IPs del servidor (E2 las usa para el permit
// WFP; en E1 solo se guardan). Se descartan las que no son IP o prefijo.
func (a *Agent) updateServerIPs(ips []string) {
	if len(ips) == 0 {
		return
	}
	var clean []string
	for _, s := range ips {
		if _, err := policyguard.ParsePrefix(s); err == nil && len(clean) < policyguard.MaxIPEntries {
			clean = append(clean, s)
		}
	}
	a.idMu.Lock()
	defer a.idMu.Unlock()
	if equalStrings(clean, a.id.ServerIPs) {
		return
	}
	a.id.ServerIPs = clean
	if err := a.d.Store.SaveIdentity(a.id); err != nil {
		a.log.Warn("no se pudieron guardar las IPs del servidor", "err", err)
	}
}

func equalStrings(x, y []string) bool {
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// handleCommands pide los comandos pendientes. E1 no tiene ejecutor: todo
// sobre se verifica y se rechaza con auditoría (un kind desconocido como
// "update" también). Cada sobre se audita una sola vez.
func (a *Agent) handleCommands(ctx context.Context) {
	envs, err := a.cp.FetchCommands(ctx)
	if err != nil {
		a.log.Warn("no se pudieron pedir los comandos", "err", err)
		return
	}
	for _, env := range envs {
		h := sha256.Sum256([]byte(env.Payload))
		key := hex.EncodeToString(h[:])
		a.idMu.Lock()
		seen := a.seenCmd[key]
		if !seen {
			if len(a.seenCmd) > 1024 {
				a.seenCmd = map[string]bool{}
			}
			a.seenCmd[key] = true
		}
		last := a.lastCmd
		a.idMu.Unlock()
		if seen {
			continue
		}
		payload, typ, err := domain.EvaluateCommand(env, a.anchor, last, a.policy.Now())
		if payload.Seq > 0 && errors.Is(err, shieldv1.ErrReplay) {
			continue // ya visto y auditado
		}
		if payload.Seq > last && payload.Kind != "" && !errors.Is(err, shieldv1.ErrBadSignature) {
			a.idMu.Lock()
			a.lastCmd = payload.Seq
			a.idMu.Unlock()
			_ = a.d.Store.PutState(stateLastCmdSeq, payload.Seq)
		}
		a.audit.Record(shieldv1.AuditEntry{Kind: domain.AuditCommandRejected,
			Message: "comando rechazado: " + errString(err),
			Detail: map[string]string{"kind": string(payload.Kind), "type": typ,
				"seq": strconv.FormatInt(payload.Seq, 10), "error": errString(err)}})
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ----------------------------------------------------------- renovación

func (a *Agent) renewLoop(ctx context.Context) {
	for {
		wait := a.cfg.RenewInterval
		if err := a.RenewIfDue(ctx); err != nil {
			a.log.Warn("no se pudo renovar el certificado", "err", err)
			wait = a.cfg.RenewRetry
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// RenewIfDue renueva el certificado a los 2/3 de su vida con una clave
// NUEVA generada en el host. El certificado nuevo se valida (clave, SAN URI
// y vigencia) antes de reemplazar al vigente.
func (a *Agent) RenewIfDue(ctx context.Context) error {
	if a.cp == nil {
		return nil
	}
	a.idMu.Lock()
	leaf, id := a.leaf, a.id
	a.idMu.Unlock()
	if leaf == nil {
		return errors.New("sin certificado vigente")
	}
	now := a.d.Clock.Now()
	if now.Before(RenewDue(leaf)) {
		return nil
	}
	key, csr, err := NewKeyAndCSR(id.AgentID)
	if err != nil {
		return err
	}
	resp, err := a.cp.RenewCert(ctx, shieldv1.CertRenewRequest{CSRPEM: csr})
	if err != nil {
		return err
	}
	cert, newLeaf, err := BuildClientCert(resp.CertPEM, resp.CAChainPEM, key)
	if err != nil {
		return err
	}
	if err := CheckAgentCert(newLeaf, id.TenantID, id.AgentID, now); err != nil {
		return err
	}
	if !newLeaf.NotAfter.After(leaf.NotAfter) {
		return fmt.Errorf("el certificado nuevo no extiende la vigencia (%s)", newLeaf.NotAfter)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	blob, err := a.d.Protector.Protect(der)
	zero(der)
	if err != nil {
		return err
	}
	id.CertPEM, id.CAChainPEM, id.KeyBlob = resp.CertPEM, resp.CAChainPEM, blob
	a.idMu.Lock()
	id.ServerIPs = a.id.ServerIPs
	if err := a.d.Store.SaveIdentity(id); err != nil {
		a.idMu.Unlock()
		return err
	}
	a.id, a.leaf = id, newLeaf
	a.idMu.Unlock()
	a.cp.SetClientCertificate(cert)
	a.log.Info("certificado renovado", "not_after", newLeaf.NotAfter)
	return nil
}
