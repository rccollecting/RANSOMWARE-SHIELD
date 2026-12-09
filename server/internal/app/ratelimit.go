package app

import (
	"sync"
	"time"

	"github.com/rccollecting/ransomware-shield/server/internal/ports"
)

// LoginAttemptsPerMinute es el límite de intentos de login por IP (§18.4).
const LoginAttemptsPerMinute = 10

// RateLimiter es una ventana fija por clave, en memoria (por proceso).
type RateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	clock  ports.Clock
	hits   map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int
}

// NewRateLimiter arma un limitador de limit eventos por window.
func NewRateLimiter(limit int, window time.Duration, clock ports.Clock) *RateLimiter {
	if clock == nil {
		clock = ports.SystemClock{}
	}
	return &RateLimiter{limit: limit, window: window, clock: clock, hits: map[string]*bucket{}}
}

// Allow cuenta un intento de key y dice si está dentro del límite.
func (r *RateLimiter) Allow(key string) bool {
	now := r.clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.hits) > 50000 {
		for k, b := range r.hits {
			if now.Sub(b.start) >= r.window {
				delete(r.hits, k)
			}
		}
	}
	b, ok := r.hits[key]
	if !ok || now.Sub(b.start) >= r.window {
		r.hits[key] = &bucket{start: now, n: 1}
		return true
	}
	b.n++
	return b.n <= r.limit
}
