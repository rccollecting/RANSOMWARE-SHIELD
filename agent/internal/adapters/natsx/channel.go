package natsx

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"ransomware-shield/agent/internal/adapters/store"
	"ransomware-shield/agent/internal/ports"
)

// Bus is the part of the NATS connection the channel uses.
type Bus interface {
	// Publish sends data on subject with Nats-Msg-Id = msgID and returns only
	// after the JetStream PubAck.
	Publish(ctx context.Context, subject, msgID string, data []byte) error
	// Request sends a request and returns the reply payload.
	Request(ctx context.Context, subject string, data []byte) ([]byte, error)
}

// Outbox is the durable queue the sender drains (store.Outbox).
type Outbox interface {
	Pending(limit int) ([]store.Entry, error)
	MarkSent(seq uint64) error
	MarkFailed(seq uint64) error
}

// Channel moves the outbox to the server and keeps the heartbeat.
type Channel struct {
	AgentID string
	Bus     Bus
	Outbox  Outbox
	Policy  ports.PolicyStore
	// Audit records rejected policies and server ips. Optional.
	Audit ports.AuditLog
	// Version is the agent version reported in the heartbeat.
	Version string
	// State supplies the sensor states of the heartbeat. Optional.
	State func() HeartbeatState
	// OnServerIPs receives the server addresses the heartbeat reply carried,
	// only when they pass validation. Optional.
	OnServerIPs func([]string)
	// HeartbeatEvery is the heartbeat period (default 15s).
	HeartbeatEvery time.Duration
	// DrainEvery is how often the outbox is checked (default 1s).
	DrainEvery time.Duration
	// MaxBackoff caps the pause after failed sends (default 30s).
	MaxBackoff time.Duration
	// Batch bounds how many entries are held in memory at once.
	Batch int
	// OnError receives non-fatal failures (dropped entries). Optional.
	OnError func(error)
}

const (
	defaultBatch          = 64
	publishTTL            = 5 * time.Second
	heartbeatTTL          = 10 * time.Second
	defaultHeartbeatEvery = 15 * time.Second
	defaultDrainEvery     = time.Second
	defaultMaxBackoff     = 30 * time.Second
)

// Run drains the outbox and sends the heartbeat until ctx is done. Failures
// never stop it: the agent keeps working and queueing while the bus is away,
// and a failed pass backs off up to MaxBackoff instead of hammering it.
func (c *Channel) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.heartbeatLoop(ctx)
	}()
	c.drainLoop(ctx)
	wg.Wait()
	return nil
}

func (c *Channel) drainLoop(ctx context.Context) {
	every := orDefault(c.DrainEvery, defaultDrainEvery)
	ceiling := orDefault(c.MaxBackoff, defaultMaxBackoff)
	wait := every
	for sleep(ctx, wait) {
		if _, err := c.Drain(ctx); err != nil && ctx.Err() == nil {
			wait = min(max(wait*2, every), ceiling)
			continue
		}
		wait = every
	}
}

func (c *Channel) heartbeatLoop(ctx context.Context) {
	every := orDefault(c.HeartbeatEvery, defaultHeartbeatEvery)
	for ok := true; ok; ok = sleep(ctx, every) {
		hctx, cancel := context.WithTimeout(ctx, heartbeatTTL)
		if _, err := c.Heartbeat(hctx); err != nil && ctx.Err() == nil {
			c.report(err)
		}
		cancel()
	}
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// sleep waits d and reports whether ctx is still live.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (c *Channel) batch() int {
	if c.Batch > 0 {
		return c.Batch
	}
	return defaultBatch
}

func (c *Channel) report(err error) {
	if c.OnError != nil {
		c.OnError(err)
	}
}

// Drain sends queued entries in order until the queue is empty or one fails.
// An entry leaves the outbox only after its PubAck, so a crash or a lost ack
// resends it (at least once); the stream drops the repeat by Nats-Msg-Id. The
// first failure stops the pass, which keeps the order. It returns how many
// entries were delivered.
func (c *Channel) Drain(ctx context.Context) (int, error) {
	sent := 0
	for {
		entries, err := c.Outbox.Pending(c.batch())
		if err != nil {
			return sent, fmt.Errorf("natsx: read outbox: %w", err)
		}
		if len(entries) == 0 {
			return sent, nil
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return sent, err
			}
			ok, err := c.send(ctx, e)
			if err != nil {
				return sent, err
			}
			if ok {
				sent++
			}
		}
	}
}

// send delivers one entry. The bool is false for an entry that was dropped.
func (c *Channel) send(ctx context.Context, e store.Entry) (bool, error) {
	subject, data, err := EncodeEntry(c.AgentID, c.Policy.Current(), e)
	if errors.Is(err, ErrUnmappable) {
		c.report(fmt.Errorf("outbox entry %s dropped: %w", e.ID, err))
		return false, c.Outbox.MarkSent(e.Seq)
	}
	if err != nil {
		return false, err
	}
	pctx, cancel := context.WithTimeout(ctx, publishTTL)
	defer cancel()
	if err := c.Bus.Publish(pctx, subject, e.ID, data); err != nil {
		_ = c.Outbox.MarkFailed(e.Seq)
		return false, fmt.Errorf("natsx: publish %s: %w", e.ID, err)
	}
	return true, c.Outbox.MarkSent(e.Seq)
}
