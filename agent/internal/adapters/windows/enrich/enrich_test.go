package enrich_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ransomware-shield/agent/internal/adapters/windows/enrich"
	"ransomware-shield/agent/internal/domain"
)

type fakeFS struct {
	mu     sync.Mutex
	size   int64
	mtime  time.Time
	hashes atomic.Int32
	delay  time.Duration
	signer string
	sigErr error
}

func (f *fakeFS) resolver() enrich.Resolver {
	return enrich.Resolver{
		Stat: func(string) (int64, time.Time, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.size, f.mtime, nil
		},
		Hash: func(string) (string, error) {
			f.hashes.Add(1)
			time.Sleep(f.delay)
			return "ab12", nil
		},
		Signer: func(string) (string, error) { return f.signer, f.sigErr },
	}
}

const img = `C:\Tools\backup.exe`

func sig() domain.Signal { return domain.Signal{Type: domain.CanaryModified, Image: img} }

func TestEnrichAllowsByHash(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0)}
	e := enrich.New(f.resolver(), func() domain.Allowlist { return domain.Allowlist{{SHA256: "AB12"}} }, 0, 8)
	out, err := e.Enrich(context.Background(), sig())
	if err != nil || !out.Allowed {
		t.Fatalf("got %+v %v", out, err)
	}
}

func TestEnrichAllowsBySignerAndPath(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0), signer: "Acme Backup Ltd"}
	al := domain.Allowlist{{Signer: "Acme Backup Ltd", Path: img}}
	e := enrich.New(f.resolver(), func() domain.Allowlist { return al }, 0, 8)
	out, _ := e.Enrich(context.Background(), sig())
	if !out.Allowed {
		t.Fatal("signed allowlisted process must be allowed")
	}
}

func TestUnsignedIsNotAllowedBySigner(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0), sigErr: errors.New("no signature")}
	al := domain.Allowlist{{Signer: "Acme Backup Ltd", Path: img}}
	e := enrich.New(f.resolver(), func() domain.Allowlist { return al }, 0, 8)
	out, err := e.Enrich(context.Background(), sig())
	if err != nil || out.Allowed {
		t.Fatalf("got %+v %v", out, err)
	}
}

func TestCacheKeyedByPathSizeMtime(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0)}
	e := enrich.New(f.resolver(), nil, 0, 8)
	for i := 0; i < 3; i++ {
		e.Enrich(context.Background(), sig())
	}
	if n := f.hashes.Load(); n != 1 {
		t.Fatalf("hashed %d times, want 1", n)
	}
	f.mu.Lock()
	f.mtime = time.Unix(2, 0)
	f.mu.Unlock()
	e.Enrich(context.Background(), sig())
	if n := f.hashes.Load(); n != 2 {
		t.Fatalf("changed mtime must rehash, got %d", n)
	}
}

func TestCacheIsBounded(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0)}
	e := enrich.New(f.resolver(), nil, 0, 2)
	for _, p := range []string{`C:\a.exe`, `C:\b.exe`, `C:\c.exe`} {
		e.Enrich(context.Background(), domain.Signal{Image: p})
	}
	if n := e.CacheLen(); n != 2 {
		t.Fatalf("len %d, want 2", n)
	}
}

func TestTimeoutLeavesNotAllowedThenCaches(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0), delay: 150 * time.Millisecond}
	e := enrich.New(f.resolver(), func() domain.Allowlist { return domain.Allowlist{{SHA256: "ab12"}} }, 20*time.Millisecond, 8)
	out, err := e.Enrich(context.Background(), sig())
	if err == nil || out.Allowed {
		t.Fatalf("want timeout and not allowed, got %+v %v", out, err)
	}
	time.Sleep(300 * time.Millisecond)
	out, err = e.Enrich(context.Background(), sig())
	if err != nil || !out.Allowed {
		t.Fatalf("late result must be cached, got %+v %v", out, err)
	}
	if n := f.hashes.Load(); n != 1 {
		t.Fatalf("hashed %d times", n)
	}
}

func TestBareImageNameIsSkipped(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0)}
	e := enrich.New(f.resolver(), func() domain.Allowlist { return domain.Allowlist{{SHA256: "ab12"}} }, 0, 8)
	out, err := e.Enrich(context.Background(), domain.Signal{Image: "backup.exe"})
	if err != nil || out.Allowed || f.hashes.Load() != 0 {
		t.Fatalf("got %+v %v", out, err)
	}
}

func TestWarmPrefillsCache(t *testing.T) {
	f := &fakeFS{size: 10, mtime: time.Unix(1, 0)}
	e := enrich.New(f.resolver(), nil, 0, 8)
	e.Warm(context.Background(), []string{img, img, `C:\x.exe`})
	if e.CacheLen() != 2 {
		t.Fatalf("len %d", e.CacheLen())
	}
	e.Enrich(context.Background(), sig())
	if f.hashes.Load() != 2 {
		t.Fatalf("hashes %d", f.hashes.Load())
	}
}
