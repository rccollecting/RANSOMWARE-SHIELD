// Package enrich resolves process identity (SHA-256, Authenticode signer,
// allowlist verdict) for signals. Results are cached by path+size+mtime in a
// bounded LRU, and a deadline guarantees the pipeline is never blocked: on
// timeout the signal is returned as not allowed (design 4.4).
package enrich

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"ransomware-shield/agent/internal/domain"
)

// DefaultTimeout is the enrichment deadline from the design.
const DefaultTimeout = 300 * time.Millisecond

// ErrTimeout means the identity was not ready in time.
var ErrTimeout = errors.New("enrich: timeout")

// Resolver holds the system probes, injected so the policy stays pure.
type Resolver struct {
	Stat   func(path string) (size int64, mtime time.Time, err error)
	Hash   func(path string) (string, error) // empty hash means skipped
	Signer func(path string) (string, error) // error means not verified
}

type flight struct {
	done chan struct{}
	p    domain.Process
	err  error
}

// Enricher implements ports.Enricher.
type Enricher struct {
	r         Resolver
	allowlist func() domain.Allowlist
	timeout   time.Duration
	max       int

	mu       sync.Mutex
	lru      *list.List
	items    map[string]*list.Element
	inflight map[string]*flight
}

type entry struct {
	key string
	p   domain.Process
}

// New builds an Enricher. allowlist may be nil, timeout <= 0 uses
// DefaultTimeout, and maxEntries bounds the cache.
func New(r Resolver, allowlist func() domain.Allowlist, timeout time.Duration, maxEntries int) *Enricher {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &Enricher{
		r: r, allowlist: allowlist, timeout: timeout, max: maxEntries,
		lru: list.New(), items: map[string]*list.Element{}, inflight: map[string]*flight{},
	}
}

// CacheLen returns the number of cached identities.
func (e *Enricher) CacheLen() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lru.Len()
}

// Enrich fills Allowed from the allowlist. Without a full path, or on any
// failure or timeout, the signal comes back unchanged (not allowed).
func (e *Enricher) Enrich(ctx context.Context, s domain.Signal) (domain.Signal, error) {
	if !strings.ContainsAny(s.Image, `\/`) {
		return s, nil
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	f := e.start(s.Image)
	select {
	case <-f.done:
	case <-ctx.Done():
		return s, ErrTimeout
	}
	if f.err != nil {
		return s, f.err
	}
	if e.allowlist != nil && e.allowlist().Allows(f.p) {
		s.Allowed = true
	}
	return s, nil
}

// Warm resolves already running processes so their first signal is a cache hit.
func (e *Enricher) Warm(ctx context.Context, paths []string) {
	for _, p := range paths {
		if ctx.Err() != nil {
			return
		}
		f := e.start(p)
		select {
		case <-f.done:
		case <-ctx.Done():
			return
		}
	}
}

// start returns the in-flight or finished lookup for path, running it in the
// background so a slow disk never holds the caller past its deadline.
func (e *Enricher) start(path string) *flight {
	f := &flight{done: make(chan struct{})}
	go func() {
		defer close(f.done)
		f.p, f.err = e.resolve(path)
	}()
	return f
}

func (e *Enricher) resolve(path string) (domain.Process, error) {
	size, mtime, err := e.r.Stat(path)
	if err != nil {
		return domain.Process{}, err
	}
	key := fmt.Sprintf("%s|%d|%d", strings.ToLower(path), size, mtime.UnixNano())

	e.mu.Lock()
	if el, ok := e.items[key]; ok {
		e.lru.MoveToFront(el)
		p := el.Value.(*entry).p
		e.mu.Unlock()
		return p, nil
	}
	if f, ok := e.inflight[key]; ok {
		e.mu.Unlock()
		<-f.done
		return f.p, f.err
	}
	f := &flight{done: make(chan struct{})}
	e.inflight[key] = f
	e.mu.Unlock()

	p := domain.Process{Path: path}
	p.SHA256, err = e.r.Hash(path)
	if err == nil {
		// A signer error only means "not verified": Signer stays empty.
		p.Signer, _ = e.r.Signer(path)
	}

	e.mu.Lock()
	delete(e.inflight, key)
	if err == nil {
		e.items[key] = e.lru.PushFront(&entry{key: key, p: p})
		for e.lru.Len() > e.max {
			last := e.lru.Back()
			e.lru.Remove(last)
			delete(e.items, last.Value.(*entry).key)
		}
	}
	e.mu.Unlock()
	f.p, f.err = p, err
	close(f.done)
	return p, err
}
