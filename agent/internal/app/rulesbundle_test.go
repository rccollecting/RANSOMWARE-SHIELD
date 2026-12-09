package app_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

const (
	rbTenant = "tenant-1"
	rbAgent  = "agent-1"
	rbKid    = "platform-2026-12"
)

var rbNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// memStore is an in-memory RulesStore.
type memStore struct {
	mu  sync.Mutex
	raw []byte
}

func (m *memStore) Load() ([]byte, error) { m.mu.Lock(); defer m.mu.Unlock(); return m.raw, nil }
func (m *memStore) Save(b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.raw = append([]byte(nil), b...)
	return nil
}

type rbFixture struct {
	priv     ed25519.PrivateKey
	trust    domain.Trust
	store    *memStore
	degraded []string
	mgr      *app.RulesManager
}

func newRB(t *testing.T) *rbFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &rbFixture{priv: priv, store: &memStore{}}
	f.trust = domain.Trust{TenantID: rbTenant, AgentID: rbAgent, Keys: map[string]ed25519.PublicKey{rbKid: pub}}
	f.rebuild()
	return f
}

func (f *rbFixture) rebuild() {
	f.mgr = app.NewRulesManager(f.store, f.trust, func() time.Time { return rbNow }, func(r string) { f.degraded = append(f.degraded, r) })
}

// signRules is the dev-only stand-in for the platform signing tool: it wraps
// a rules document in a rules envelope signed with key.
func signRules(t *testing.T, key ed25519.PrivateKey, kid string, seq int64, rules []byte) []byte {
	t.Helper()
	p := domain.EnvelopePayload{
		Kind: domain.KindRules, TenantID: rbTenant, Target: "*", Seq: seq,
		IssuedAt: rbNow.Add(-time.Minute), ExpiresAt: rbNow.Add(24 * time.Hour), Body: rules,
	}
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(domain.Envelope{Payload: body, Sigs: []domain.Signature{{Kid: kid, Sig: ed25519.Sign(key, body)}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *rbFixture) sign(t *testing.T, seq int64, rules string) []byte {
	return signRules(t, f.priv, rbKid, seq, []byte(rules))
}

func ruleDoc(id, image string) string {
	return fmt.Sprintf(`{"version":1,"rules":[{"id":%q,"signal":"bcdedit_recovery_disabled","images":[%q],"all":["set x"]}]}`, id, image)
}

func matches(m *app.RulesManager, cmd string) int { return len(m.Current().Match(cmd)) }

func TestApplyAcceptsSignedBundleAndSwaps(t *testing.T) {
	f := newRB(t)
	if err := f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone"))); err != nil {
		t.Fatalf("valid bundle rejected: %v", err)
	}
	if matches(f.mgr, "toolone set x") != 1 {
		t.Fatal("rule from the bundle does not match")
	}
	if err := f.mgr.Apply(f.sign(t, 2, ruleDoc("b", "tooltwo"))); err != nil {
		t.Fatalf("second bundle rejected: %v", err)
	}
	if matches(f.mgr, "toolone set x") != 0 || matches(f.mgr, "tooltwo set x") != 1 {
		t.Fatal("hot reload did not replace the rules")
	}
}

func TestApplyRejectsBadSignatureAndKeepsLastGood(t *testing.T) {
	f := newRB(t)
	if err := f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone"))); err != nil {
		t.Fatal(err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	err := f.mgr.Apply(signRules(t, other, rbKid, 2, []byte(ruleDoc("b", "tooltwo"))))
	if !errors.Is(err, domain.ErrBadSignature) {
		t.Fatalf("forged bundle: got %v, want ErrBadSignature", err)
	}
	err = f.mgr.Apply(signRules(t, other, "unknown-kid", 3, []byte(ruleDoc("b", "tooltwo"))))
	if !errors.Is(err, domain.ErrBadSignature) {
		t.Fatalf("unknown kid: got %v", err)
	}
	if matches(f.mgr, "toolone set x") != 1 || matches(f.mgr, "tooltwo set x") != 0 {
		t.Fatal("last good rules were not kept")
	}
}

func TestApplyRejectsReplayAndWrongKind(t *testing.T) {
	f := newRB(t)
	if err := f.mgr.Apply(f.sign(t, 5, ruleDoc("a", "toolone"))); err != nil {
		t.Fatal(err)
	}
	for _, seq := range []int64{5, 4} {
		if err := f.mgr.Apply(f.sign(t, seq, ruleDoc("b", "tooltwo"))); !errors.Is(err, domain.ErrReplay) {
			t.Fatalf("seq %d: got %v, want ErrReplay", seq, err)
		}
	}
	// A correctly signed envelope of another kind must not load as rules.
	p := domain.EnvelopePayload{Kind: domain.KindPolicy, TenantID: rbTenant, Target: "*", Seq: 9,
		IssuedAt: rbNow, ExpiresAt: rbNow.Add(time.Hour), Body: []byte(ruleDoc("b", "tooltwo"))}
	body, _ := json.Marshal(p)
	raw, _ := json.Marshal(domain.Envelope{Payload: body, Sigs: []domain.Signature{{Kid: rbKid, Sig: ed25519.Sign(f.priv, body)}}})
	if err := f.mgr.Apply(raw); err == nil {
		t.Fatal("policy envelope accepted as rules")
	}
	if matches(f.mgr, "toolone set x") != 1 {
		t.Fatal("last good rules were lost")
	}
}

func TestApplyRejectsOversizedAndMalformedRules(t *testing.T) {
	f := newRB(t)
	if err := f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone"))); err != nil {
		t.Fatal(err)
	}
	var many strings.Builder
	many.WriteString(`{"version":1,"rules":[`)
	for i := 0; i < app.MaxCmdRules+1; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `{"id":"r%d","signal":"bcdedit_recovery_disabled","images":["t%d"]}`, i, i)
	}
	many.WriteString(`]}`)
	phrases := strings.TrimSuffix(strings.Repeat(`"p",`, app.MaxCmdPhrases+1), ",")
	cases := map[string]string{
		"too many rules":   many.String(),
		"long phrase":      fmt.Sprintf(`{"version":1,"rules":[{"id":"x","signal":"bcdedit_recovery_disabled","images":["t"],"all":[%q]}]}`, strings.Repeat("a", app.MaxCmdPatternLen+1)),
		"too many phrases": `{"version":1,"rules":[{"id":"x","signal":"bcdedit_recovery_disabled","images":["t"],"any":[` + phrases + `]}]}`,
		"unknown field":    `{"version":1,"rules":[],"exec":"calc"}`,
		"not an object":    `"rules"`,
		"huge document":    `{"version":1,"rules":[],"pad":"` + strings.Repeat("a", app.MaxRulesBytes) + `"}`,
	}
	seq := int64(2)
	for name, doc := range cases {
		if err := f.mgr.Apply(f.sign(t, seq, doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
		seq++
	}
	if matches(f.mgr, "toolone set x") != 1 {
		t.Fatal("last good rules were not kept after rejections")
	}
	// A rejected bundle must not burn its seq: a valid one right after works.
	if err := f.mgr.Apply(f.sign(t, 2, ruleDoc("c", "toolthree"))); err != nil {
		t.Fatalf("valid bundle after rejections: %v", err)
	}
}

func TestStartLoadsPersistedBundleAcrossRestart(t *testing.T) {
	f := newRB(t)
	if err := f.mgr.Apply(f.sign(t, 3, ruleDoc("a", "toolone"))); err != nil {
		t.Fatal(err)
	}
	f.rebuild()
	if err := f.mgr.Start(); err != nil {
		t.Fatal(err)
	}
	if matches(f.mgr, "toolone set x") != 1 || len(f.degraded) != 0 {
		t.Fatalf("persisted rules not loaded (degraded=%v)", f.degraded)
	}
	// Anti-replay survives the restart.
	if err := f.mgr.Apply(f.sign(t, 3, ruleDoc("b", "tooltwo"))); !errors.Is(err, domain.ErrReplay) {
		t.Fatalf("replay after restart: %v", err)
	}
}

func TestStartLoadsExpiredButSignedBundle(t *testing.T) {
	f := newRB(t)
	if err := f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone"))); err != nil {
		t.Fatal(err)
	}
	f.mgr = app.NewRulesManager(f.store, f.trust, func() time.Time { return rbNow.Add(90 * 24 * time.Hour) }, func(string) {})
	if err := f.mgr.Start(); err != nil {
		t.Fatal(err)
	}
	if matches(f.mgr, "toolone set x") != 1 {
		t.Fatal("old signed bundle must still protect an offline agent")
	}
}

func TestStartWithNothingValidIsDegradedNotSilent(t *testing.T) {
	f := newRB(t)
	if err := f.mgr.Start(); err != nil {
		t.Fatal(err)
	}
	if len(f.degraded) != 1 || f.mgr.Current() == nil || matches(f.mgr, "toolone set x") != 0 {
		t.Fatalf("no bundle: degraded=%v", f.degraded)
	}
	// A tampered file on disk is also degraded, and a later good bundle recovers.
	f.store.raw = []byte(`{"payload":"AAAA","sigs":[]}`)
	f.degraded = nil
	f.rebuild()
	if err := f.mgr.Start(); err != nil || len(f.degraded) != 1 {
		t.Fatalf("tampered file: err=%v degraded=%v", err, f.degraded)
	}
	if err := f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone"))); err != nil || matches(f.mgr, "toolone set x") != 1 {
		t.Fatalf("recovery failed: %v", err)
	}
}

func TestSubscribersGetEachSwapAndRejectionDoesNotNotify(t *testing.T) {
	f := newRB(t)
	var got []*app.CmdRuleSet
	f.mgr.Subscribe(func(rs *app.CmdRuleSet) { got = append(got, rs) })
	_ = f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone")))
	_ = f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone")))
	if len(got) != 1 || len(got[0].Match("toolone set x")) != 1 {
		t.Fatalf("subscriber calls: %d", len(got))
	}
}

func TestHotReloadIsRaceFree(t *testing.T) {
	f := newRB(t)
	_ = f.mgr.Apply(f.sign(t, 1, ruleDoc("a", "toolone")))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					rs := f.mgr.Current()
					if n := len(rs.Match("toolone set x")) + len(rs.Match("tooltwo set x")); n != 1 {
						t.Errorf("saw %d matching rules, want exactly 1 (torn swap)", n)
						return
					}
				}
			}
		}()
	}
	for seq := int64(2); seq < 60; seq++ {
		img := "toolone"
		if seq%2 == 1 {
			img = "tooltwo"
		}
		if err := f.mgr.Apply(f.sign(t, seq, ruleDoc("r", img))); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}

func TestShippedSourceSignsAndLoads(t *testing.T) {
	src, err := os.ReadFile(shippedRules)
	if err != nil {
		t.Fatal(err)
	}
	f := newRB(t)
	if err := f.mgr.Apply(f.sign(t, 1, string(src))); err != nil {
		t.Fatalf("shipped source rejected as a signed bundle: %v", err)
	}
	if got := f.mgr.Current().Match("vssadmin delete shadows /all"); len(got) == 0 {
		t.Fatal("signed shipped rules do not detect the corpus sample")
	}
}
