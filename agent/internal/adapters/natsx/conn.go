package natsx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
)

// Reconnect pacing. nats.go retries on its own; when it gives up (the server
// refused the credentials twice) the supervisor dials again with a growing
// pause, so a renewed JWT is picked up without restarting the agent.
const (
	defaultReconnectWait = 2 * time.Second
	maxRedialWait        = 30 * time.Second
	connectTimeout       = 10 * time.Second
	inboxPrefix          = "_INBOX." // the agent JWT allows _INBOX.<agent>.>
)

// ErrNotConnected is returned while the channel has no live connection.
var ErrNotConnected = errors.New("natsx: not connected")

// Config is what Connect needs.
type Config struct {
	// URL is the agents endpoint, wss://agents.<domain>/nats.
	URL string
	// CAPin is the SERVER_CA_PIN list; empty verifies against system roots.
	CAPin   string
	AgentID string
	Creds   Credentials
	// ReconnectWait is the pause between reconnect attempts (default 2s).
	ReconnectWait time.Duration
	// OnAsyncError receives asynchronous protocol errors (permission
	// violations, authorization failures). The text never carries secrets.
	OnAsyncError func(error)
}

// Conn is one NATS connection. It reconnects on its own, forever, and never
// buffers publishes while offline: the outbox is the only queue.
type Conn struct {
	mu   sync.RWMutex
	nc   *nats.Conn
	js   nats.JetStreamContext
	done chan struct{}
	once sync.Once
}

var _ Bus = (*Conn)(nil)

// Connect opens the channel. It returns without an error while the server is
// unreachable (the connection keeps retrying in the background), so an agent
// that boots without network still starts. Only a bad configuration fails.
func Connect(cfg Config) (*Conn, error) {
	host, err := ValidateURL(cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.Creds == nil || cfg.AgentID == "" {
		return nil, errors.New("natsx: credentials and agent id are required")
	}
	tlsCfg, err := NewTLSConfig(host, cfg.CAPin, cfg.Creds)
	if err != nil {
		return nil, err
	}
	c := &Conn{done: make(chan struct{})}
	go c.supervise(cfg, tlsCfg)
	return c, nil
}

func options(cfg Config, tlsCfg *tls.Config, closed chan<- struct{}) []nats.Option {
	wait := cfg.ReconnectWait
	if wait <= 0 {
		wait = defaultReconnectWait
	}
	report := func(err error) {
		if cfg.OnAsyncError != nil && err != nil {
			cfg.OnAsyncError(err)
		}
	}
	return []nats.Option{
		nats.Secure(tlsCfg),
		// Read the sealed seed only while signing: the callback opens it,
		// signs the server nonce and wipes it.
		nats.UserJWT(cfg.Creds.UserJWT, cfg.Creds.Sign),
		nats.CustomInboxPrefix(inboxPrefix + cfg.AgentID),
		nats.Timeout(connectTimeout),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(wait),
		nats.ReconnectJitter(wait/4, wait),
		nats.ReconnectBufSize(-1), // the outbox is the queue, not memory
		nats.RetryOnFailedConnect(true),
		nats.NoEcho(),
		nats.ErrorHandler(func(_ *nats.Conn, _ *nats.Subscription, err error) { report(err) }),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) { report(err) }),
		// Refused credentials (expired, revoked) surface here, not as an async error.
		nats.ReconnectErrHandler(func(_ *nats.Conn, err error) { report(err) }),
		nats.ClosedHandler(func(*nats.Conn) {
			select {
			case closed <- struct{}{}:
			default:
			}
		}),
	}
}

// supervise keeps one connection alive: nats.go retries transport failures
// itself, and when it closes the connection for good (credentials refused)
// the supervisor dials again after a growing pause.
func (c *Conn) supervise(cfg Config, tlsCfg *tls.Config) {
	pause := cfg.ReconnectWait
	if pause <= 0 {
		pause = defaultReconnectWait
	}
	for {
		closed := make(chan struct{}, 1)
		nc, err := nats.Connect(cfg.URL, options(cfg, tlsCfg, closed)...)
		if err != nil {
			if cfg.OnAsyncError != nil {
				cfg.OnAsyncError(fmt.Errorf("natsx: dial: %w", err))
			}
		} else {
			js, _ := nc.JetStream()
			c.mu.Lock()
			c.nc, c.js = nc, js
			c.mu.Unlock()
			select {
			case <-c.done:
				nc.Close()
				return
			case <-closed:
			}
		}
		select {
		case <-c.done:
			return
		case <-time.After(pause):
		}
		pause = min(pause*2, maxRedialWait)
	}
}

func (c *Conn) conn() (*nats.Conn, nats.JetStreamContext, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.nc == nil || !c.nc.IsConnected() {
		return nil, nil, ErrNotConnected
	}
	return c.nc, c.js, nil
}

// Publish implements Bus: a JetStream publish that returns after the PubAck.
// A repeat of a Nats-Msg-Id inside the stream's window is acked as Duplicate,
// which is success: the server already holds the message.
func (c *Conn) Publish(ctx context.Context, subject, msgID string, data []byte) error {
	_, js, err := c.conn()
	if err != nil {
		return err
	}
	// A denied or lost publish never gets an ack: never wait without a bound.
	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()
	m := nats.NewMsg(subject)
	m.Data = data
	m.Header.Set(nats.MsgIdHdr, msgID)
	_, err = js.PublishMsg(m, nats.Context(ctx))
	return err
}

// Request implements Bus.
func (c *Conn) Request(ctx context.Context, subject string, data []byte) ([]byte, error) {
	nc, _, err := c.conn()
	if err != nil {
		return nil, err
	}
	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()
	msg, err := nc.RequestWithContext(ctx, subject, data)
	if err != nil {
		return nil, err
	}
	return msg.Data, nil
}

func withDefaultTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, publishTTL)
}

// Connected reports whether the connection is up.
func (c *Conn) Connected() bool {
	_, _, err := c.conn()
	return err == nil
}

// Close stops the supervisor and closes the connection.
func (c *Conn) Close() {
	c.once.Do(func() { close(c.done) })
	c.mu.Lock()
	nc := c.nc
	c.mu.Unlock()
	if nc != nil {
		nc.Close()
	}
}
