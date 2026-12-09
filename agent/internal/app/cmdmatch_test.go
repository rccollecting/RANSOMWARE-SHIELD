package app_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"ransomware-shield/agent/internal/app"
	"ransomware-shield/agent/internal/domain"
)

// The engine is generic: it knows nothing about attack tools. Detection
// rules are data. The engine tests use harmless synthetic rules from
// testdata; the corpus test loads the real shipped rules and the sample
// command lines, also from files.
const (
	genericRules = "testdata/rules_generic.json"
	shippedRules = "../../rules/sabotage.json"
	corpusFile   = "testdata/cmdlines.json"
)

func loadRules(t *testing.T, path string) *app.CmdRuleSet {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := app.ParseCmdRules(data)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return rs
}

func ids(fs []app.CmdFinding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule+"/"+string(f.Type))
	}
	return strings.Join(out, ",")
}

func TestEngineSemantics(t *testing.T) {
	m := loadRules(t, genericRules)
	cases := []struct {
		name, cmd, want string
	}{
		{"adjacent phrase", `toolx frob widgets now`, "adjacent/shadow_copy_delete_cmd"},
		{"adjacent phrase wrong order", `toolx widgets frob`, ""},
		{"adjacent phrase split by other token", `toolx frob big widgets`, ""},
		{"case path and exe suffix", `C:\Tools\TOOLX.EXE FROB Widgets`, "adjacent/shadow_copy_delete_cmd"},
		{"quotes and carets", `"toolx" "fr^ob" wid^gets`, "adjacent/shadow_copy_delete_cmd"},
		{"wrapped in a shell line", `shell /c "toolx frob widgets /all"`, "adjacent/shadow_copy_delete_cmd"},
		{"image alone is not enough", `toolx list`, ""},
		{"all items any order", `tooly beta x alpha`, "any_order/bcdedit_recovery_disabled"},
		{"all items one missing", `tooly alpha`, ""},
		{"alternatives first", `toolz mode yes`, "alternatives/backup_catalog_delete_cmd"},
		{"alternatives second image", `toolz2 mode 1`, "alternatives/backup_catalog_delete_cmd"},
		{"alternatives no match", `toolz mode off`, ""},
		{"prefix and any wildcard", `toolw -flagx enable zzalphazz`, "wildcards/defender_tamper"},
		{"prefix wildcard on any", `toolw -flag enable beta7`, "wildcards/defender_tamper"},
		{"suffix wildcard on any", `toolw -flagq enable xgamma`, "wildcards/defender_tamper"},
		{"wildcard any unmet", `toolw -flagx enable delta`, ""},
		{"segments isolate commands", `toolx list & other frob widgets`, ""},
		{"segment each side", `other & toolx frob widgets ; tooly alpha beta`, "adjacent/shadow_copy_delete_cmd,any_order/bcdedit_recovery_disabled"},
		{"line scope crosses pipes", `objq list | foreach {$_.erase()}`, "line_scope/defense_evasion"},
		{"line scope prefix", `objq purge-all`, "line_scope/defense_evasion"},
		{"empty", ``, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ids(m.Match(c.cmd)); got != c.want {
				t.Fatalf("Match(%q) = %q, want %q", c.cmd, got, c.want)
			}
		})
	}
}

func TestFindingCarriesAttribution(t *testing.T) {
	m := loadRules(t, genericRules)
	if got := m.Match(`toolx frob widgets`); len(got) != 1 || got[0].Attribute != app.AttributeParent {
		t.Fatalf("tool rule = %+v, want parent attribution", got)
	}
	if got := m.Match(`tooly alpha beta`); len(got) != 1 || got[0].Attribute != app.AttributeSelf {
		t.Fatalf("default attribution = %+v, want self", got)
	}
}

func TestParseCmdRulesRejectsBadRuleSets(t *testing.T) {
	bad := map[string]string{
		"unknown field":   `{"version":1,"rules":[{"id":"a","signal":"canary_modified","images":["x"],"bogus":1}]}`,
		"unknown signal":  `{"version":1,"rules":[{"id":"a","signal":"nope","images":["x"]}]}`,
		"no image":        `{"version":1,"rules":[{"id":"a","signal":"canary_modified","images":[]}]}`,
		"empty id":        `{"version":1,"rules":[{"id":"","signal":"canary_modified","images":["x"]}]}`,
		"duplicate id":    `{"version":1,"rules":[{"id":"a","signal":"canary_modified","images":["x"]},{"id":"a","signal":"canary_modified","images":["y"]}]}`,
		"bad attribute":   `{"version":1,"rules":[{"id":"a","signal":"canary_modified","images":["x"],"attribute":"grandparent"}]}`,
		"bad scope":       `{"version":1,"rules":[{"id":"a","signal":"canary_modified","images":["x"],"scope":"galaxy"}]}`,
		"wrong version":   `{"version":2,"rules":[]}`,
		"not json":        `rules: []`,
		"trailing data":   `{"version":1,"rules":[]} {}`,
		"empty phrase":    `{"version":1,"rules":[{"id":"a","signal":"canary_modified","images":["x"],"all":[" "]}]}`,
		"catch-all image": `{"version":1,"rules":[{"id":"a","signal":"canary_modified","images":["*"]}]}`,
	}
	for name, doc := range bad {
		if _, err := app.ParseCmdRules([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := app.ParseCmdRules([]byte(`{"version":1,"rules":[]}`)); err != nil {
		t.Errorf("empty rule set rejected: %v", err)
	}
}

type corpusCase struct {
	Cmd  string   `json:"cmd"`
	Want []string `json:"want"` // "rule/signal", order-insensitive; empty means benign
}

func TestShippedRulesAgainstCorpus(t *testing.T) {
	m := loadRules(t, shippedRules)
	raw, err := os.ReadFile(corpusFile)
	if err != nil {
		t.Fatal(err)
	}
	var corpus []corpusCase
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	var benign, malicious int
	for _, c := range corpus {
		got := map[string]bool{}
		for _, f := range m.Match(c.Cmd) {
			got[f.Rule+"/"+string(f.Type)] = true
		}
		if len(c.Want) == 0 {
			benign++
		} else {
			malicious++
		}
		if len(got) != len(c.Want) {
			t.Errorf("Match(%q) = %v, want %v", c.Cmd, keys(got), c.Want)
			continue
		}
		for _, w := range c.Want {
			if !got[w] {
				t.Errorf("Match(%q) = %v, want %v", c.Cmd, keys(got), c.Want)
			}
		}
	}
	// Guard against a silently empty or one-sided corpus.
	if malicious < 20 || benign < 10 {
		t.Fatalf("corpus too small: %d malicious, %d benign", malicious, benign)
	}
}

func TestShippedRulesCoverEverySabotageSignal(t *testing.T) {
	m := loadRules(t, shippedRules)
	have := map[domain.SignalType]bool{}
	for _, s := range m.SignalTypes() {
		have[s] = true
	}
	for _, s := range []domain.SignalType{
		domain.ShadowCopyDeleteCmd, domain.BackupCatalogDeleteCmd, domain.BcdeditRecoveryOff,
		domain.BackupServiceStopped, domain.DefenderTamper, domain.DefenseEvasion,
	} {
		if !have[s] {
			t.Errorf("shipped rules have no rule for %s", s)
		}
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
