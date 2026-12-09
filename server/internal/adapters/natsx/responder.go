package natsx

import (
	"context"
	"time"

	"github.com/nats-io/nats.go"
)

// HeartbeatHandler turns a heartbeat request into the reply bytes.
type HeartbeatHandler interface {
	Handle(ctx context.Context, tenant, subject string, data []byte) []byte
}

// PolicyHandler turns an rpc.policy.get request into the reply bytes.
type PolicyHandler interface {
	Handle(ctx context.Context, tenant string) []byte
}

// Request subjects answered by the control plane. Agents may publish exactly
// these (see IssueAgentUser).
const (
	heartbeatSubject = "hb.*"
	policySubject    = "rpc.policy.get"
	responderQueue   = "ingest"
	requestBudget    = 5 * time.Second
)

// Responder answers the request/reply subjects of one tenant account. The
// tenant is the account of Conn: the credential, never a message field. A
// store failure is answered with a transient error reply, so the agent
// retries instead of waiting out a timeout.
type Responder struct {
	Conn       *nats.Conn
	Tenant     string
	Heartbeats HeartbeatHandler
	Policy     PolicyHandler

	subs []*nats.Subscription
}

// Start subscribes and returns once the subscriptions are active.
func (r *Responder) Start() error {
	hb, err := r.Conn.QueueSubscribe(heartbeatSubject, responderQueue, func(m *nats.Msg) {
		ctx, cancel := context.WithTimeout(context.Background(), requestBudget)
		defer cancel()
		_ = m.Respond(r.Heartbeats.Handle(ctx, r.Tenant, m.Subject, m.Data))
	})
	if err != nil {
		return err
	}
	pol, err := r.Conn.QueueSubscribe(policySubject, responderQueue, func(m *nats.Msg) {
		ctx, cancel := context.WithTimeout(context.Background(), requestBudget)
		defer cancel()
		_ = m.Respond(r.Policy.Handle(ctx, r.Tenant))
	})
	if err != nil {
		_ = hb.Unsubscribe()
		return err
	}
	r.subs = []*nats.Subscription{hb, pol}
	return r.Conn.Flush()
}

// Close drops the subscriptions.
func (r *Responder) Close() {
	for _, s := range r.subs {
		_ = s.Unsubscribe()
	}
	r.subs = nil
}
