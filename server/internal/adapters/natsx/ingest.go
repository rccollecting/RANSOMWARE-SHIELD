package natsx

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/nats-io/nats.go"
)

// Names and limits of the per-tenant event stream (design 5.2).
const (
	EventsStream      = "EVENTS"
	IngestConsumer    = "ingest"
	DefaultMaxDeliver = 10

	eventsMaxAge     = 7 * 24 * time.Hour
	eventsMaxBytes   = 1 << 30
	eventsDedupe     = 2 * time.Minute
	ingestAckWait    = 30 * time.Second
	fetchBatch       = 16
	fetchWait        = 2 * time.Second
	reconnectBackoff = time.Second
)

// EventHandler processes the messages of one tenant's EVENTS stream.
type EventHandler interface {
	// Process returns nil when the message is finished (ack) and an error when
	// it is transient (no ack, redelivery with backoff).
	Process(ctx context.Context, tenant, subject string, data []byte) error
	// DeadLetter records a message given up on after its last delivery.
	DeadLetter(ctx context.Context, tenant, subject, msgID string, data []byte, deliveries int, cause error) error
}

// EnsureEventsStream creates the tenant's EVENTS stream or brings an existing
// one to the designed configuration: file storage, 7 days, 1 GB per tenant and
// a 2 minute Nats-Msg-Id duplicate window.
func EnsureEventsStream(js nats.JetStreamContext) error {
	cfg := &nats.StreamConfig{
		Name: EventsStream, Subjects: []string{"evt.>"}, Storage: nats.FileStorage,
		Retention: nats.LimitsPolicy, MaxAge: eventsMaxAge, MaxBytes: eventsMaxBytes, Duplicates: eventsDedupe,
	}
	if _, err := js.StreamInfo(EventsStream); err != nil {
		if !errors.Is(err, nats.ErrStreamNotFound) {
			return err
		}
		_, err = js.AddStream(cfg)
		return err
	}
	_, err := js.UpdateStream(cfg)
	return err
}

// IngestRunner consumes the EVENTS stream of one tenant account. The tenant
// is the account of Conn: it is the credential, never a message field.
type IngestRunner struct {
	Conn       *nats.Conn
	Tenant     string
	Handler    EventHandler
	Log        *slog.Logger
	MaxDeliver int                              // default DefaultMaxDeliver
	Delay      func(delivery int) time.Duration // redelivery backoff after a transient error
}

func (r *IngestRunner) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

func (r *IngestRunner) maxDeliver() int {
	if r.MaxDeliver > 0 {
		return r.MaxDeliver
	}
	return DefaultMaxDeliver
}

// Run consumes until ctx is done. A bus outage is retried with a pause; the
// stream keeps what agents published meanwhile.
func (r *IngestRunner) Run(ctx context.Context) error {
	for ctx.Err() == nil {
		if err := r.consume(ctx); err != nil && ctx.Err() == nil {
			r.log().Error("ingest consumer stopped, retrying", "tenant", r.Tenant, "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(reconnectBackoff):
			}
		}
	}
	return nil
}

func (r *IngestRunner) consume(ctx context.Context) error {
	js, err := r.Conn.JetStream()
	if err != nil {
		return err
	}
	if err := EnsureEventsStream(js); err != nil {
		return err
	}
	sub, err := js.PullSubscribe("evt.>", IngestConsumer, nats.BindStream(EventsStream),
		nats.AckExplicit(), nats.MaxDeliver(r.maxDeliver()), nats.AckWait(ingestAckWait))
	if err != nil {
		return err
	}
	defer func() { _ = sub.Unsubscribe() }()
	for ctx.Err() == nil {
		fctx, cancel := context.WithTimeout(ctx, fetchWait)
		msgs, err := sub.Fetch(fetchBatch, nats.Context(fctx))
		cancel()
		switch {
		case errors.Is(err, nats.ErrTimeout), errors.Is(err, context.DeadlineExceeded):
			continue
		case err != nil:
			return err
		}
		for _, m := range msgs {
			r.handle(ctx, m)
		}
	}
	return nil
}

// handle applies the ack policy: finished messages (stored, duplicate, poison)
// are acked; transient errors are nak'd with a delay and never acked; a
// message on its last delivery goes to the audited dead letter first.
func (r *IngestRunner) handle(ctx context.Context, m *nats.Msg) {
	deliveries := 1
	if md, err := m.Metadata(); err == nil {
		deliveries = int(md.NumDelivered)
	}
	err := r.Handler.Process(ctx, r.Tenant, m.Subject, m.Data)
	if err == nil {
		_ = m.Ack()
		return
	}
	if deliveries >= r.maxDeliver() {
		derr := r.Handler.DeadLetter(ctx, r.Tenant, m.Subject, m.Header.Get(nats.MsgIdHdr), m.Data, deliveries, err)
		if derr == nil {
			_ = m.Term()
			return
		}
		// The stream still holds the message (limits retention), so nothing is
		// lost: leave it for an operator and say so loudly.
		r.log().Error("dead letter write failed, message kept in the stream", "tenant", r.Tenant, "err", derr)
	}
	delay := time.Second
	if r.Delay != nil {
		delay = r.Delay(deliveries)
	}
	_ = m.NakWithDelay(delay)
}
