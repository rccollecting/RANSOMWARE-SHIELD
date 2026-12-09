package app

import (
	"testing"
	"time"
)

func TestIPLimiterBlocksTheEleventhAttemptInAMinuteWithoutEvaluatingAnything(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	l := NewIPLimiter(10, time.Minute, func() time.Time { return now })

	for i := 1; i <= 10; i++ {
		if !l.Allow("203.0.113.7") {
			t.Fatalf("attempt %d must be allowed", i)
		}
	}
	if l.Allow("203.0.113.7") {
		t.Error("attempt 11 within the minute must be refused")
	}
	if !l.Allow("198.51.100.1") {
		t.Error("another IP has its own budget")
	}

	now = now.Add(59 * time.Second)
	if l.Allow("203.0.113.7") {
		t.Error("still inside the window after 59 s")
	}
	now = now.Add(2 * time.Second) // the first hits are now older than 60 s
	if !l.Allow("203.0.113.7") {
		t.Error("window slid: attempts must be allowed again")
	}
}

func TestIPLimiterRefusedAttemptsDoNotExtendTheBlock(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	l := NewIPLimiter(2, time.Minute, func() time.Time { return now })
	l.Allow("ip")
	l.Allow("ip")
	for i := 0; i < 30; i++ {
		now = now.Add(time.Second)
		l.Allow("ip") // hammering while blocked
	}
	now = now.Add(31 * time.Second) // 61 s after the two original hits
	if !l.Allow("ip") {
		t.Error("after the original hits aged out the IP must be free, even if it kept hammering")
	}
}

func TestIPLimiterForgetsIdleIPs(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	l := NewIPLimiter(1, time.Minute, func() time.Time { return now })
	for _, ip := range []string{"a", "b", "c"} {
		l.Allow(ip)
	}
	now = now.Add(2 * time.Minute)
	l.Allow("d")
	if n := l.tracked(); n != 1 {
		t.Errorf("tracked IPs = %d, want 1 (idle ones pruned)", n)
	}
}

func TestLockoutPolicy(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	if LockedAt(now, nil) {
		t.Error("no locked_until means unlocked")
	}
	until := now.Add(LockDuration)
	if !LockedAt(now, &until) {
		t.Error("before locked_until the account is locked")
	}
	if LockedAt(until, &until) {
		t.Error("at locked_until the lock is over")
	}
	if MaxFailures != 5 || LockDuration != 15*time.Minute {
		t.Errorf("policy = %d failures / %v, want 5 / 15m", MaxFailures, LockDuration)
	}
}
