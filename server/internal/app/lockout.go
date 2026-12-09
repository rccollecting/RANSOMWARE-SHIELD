package app

import (
	"sync"
	"time"
)

// Login limits from design 18.4.
const (
	MaxFailures  = 5                // consecutive password or TOTP failures that lock an account
	LockDuration = 15 * time.Minute // temporary on purpose: a lock must not become a DoS on owners
	IPAttempts   = 10               // login attempts per IP per window
	IPWindow     = time.Minute
)

// LockedAt reports whether an account with this locked_until is locked at now.
func LockedAt(now time.Time, lockedUntil *time.Time) bool {
	return lockedUntil != nil && now.Before(*lockedUntil)
}

// IPLimiter is a sliding-window limiter kept in memory (per process).
type IPLimiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu   sync.Mutex
	hits map[string][]time.Time
}

// NewIPLimiter allows `limit` attempts per `window` for each key, with an injected clock.
func NewIPLimiter(limit int, window time.Duration, now func() time.Time) *IPLimiter {
	return &IPLimiter{limit: limit, window: window, now: now, hits: map[string][]time.Time{}}
}

// Allow records an attempt and reports whether it is within budget. Refused
// attempts are not recorded, so hammering does not extend the block.
func (l *IPLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.prune(now)
	if len(l.hits[ip]) >= l.limit {
		return false
	}
	l.hits[ip] = append(l.hits[ip], now)
	return true
}

// prune drops hits older than the window and IPs left without hits.
func (l *IPLimiter) prune(now time.Time) {
	cutoff := now.Add(-l.window)
	for ip, hs := range l.hits {
		i := 0
		for i < len(hs) && !hs[i].After(cutoff) {
			i++
		}
		if i == len(hs) {
			delete(l.hits, ip)
		} else {
			l.hits[ip] = hs[i:]
		}
	}
}

func (l *IPLimiter) tracked() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.hits)
}
