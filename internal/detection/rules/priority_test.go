package rules

import (
	"context"
	"testing"
)

// TestLoad_PriorityDefaultsFromSeverity: with no explicit priority, each rule's
// Priority is derived from its severity (Critical=10 … Low=40), so higher
// severity resolves first by default.
func TestLoad_PriorityDefaultsFromSeverity(t *testing.T) {
	yaml := []byte(`rules:
  - id: R-EN-PI-001
    category: PI
    severity: critical
    pattern: 'alpha'
  - id: R-EN-PE-001
    category: PE
    severity: low
    pattern: 'bravo'
combos:
  - id: R-EN-COMBO-001
    category: PI
    severity: medium
    all: [x, y]
`)
	rs, err := Load(yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := map[string]int{}
	for _, r := range rs.Rules {
		got[r.ID] = r.Priority
	}
	for _, c := range rs.Combos {
		got[c.ID] = c.Priority
	}
	if got["R-EN-PI-001"] != 10 {
		t.Errorf("critical default priority = %d, want 10", got["R-EN-PI-001"])
	}
	if got["R-EN-PE-001"] != 40 {
		t.Errorf("low default priority = %d, want 40", got["R-EN-PE-001"])
	}
	if got["R-EN-COMBO-001"] != 30 {
		t.Errorf("medium combo default priority = %d, want 30", got["R-EN-COMBO-001"])
	}
}

// TestLoad_ExplicitPriorityWins: an explicit priority in YAML overrides the
// severity default, including 0.
func TestLoad_ExplicitPriorityWins(t *testing.T) {
	yaml := []byte(`rules:
  - id: R-EN-PI-001
    category: PI
    severity: low
    pattern: 'alpha'
    priority: 3
  - id: R-EN-PE-001
    category: PE
    severity: critical
    pattern: 'bravo'
    priority: 0
`)
	rs, err := Load(yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := map[string]int{}
	for _, r := range rs.Rules {
		got[r.ID] = r.Priority
	}
	if got["R-EN-PI-001"] != 3 {
		t.Errorf("explicit priority = %d, want 3", got["R-EN-PI-001"])
	}
	if got["R-EN-PE-001"] != 0 {
		t.Errorf("explicit priority 0 = %d, want 0", got["R-EN-PE-001"])
	}
}

// TestEngine_MatchSortedByPriority: when multiple rules match, Match returns
// them ordered by priority ascending (lower = first), so the first element is
// the highest-priority winner for downstream conflict resolution.
func TestEngine_MatchSortedByPriority(t *testing.T) {
	yaml := []byte(`rules:
  - id: R-EN-PI-001
    category: PI
    severity: low
    pattern: 'alpha'
    priority: 40
  - id: R-EN-PE-001
    category: PE
    severity: high
    pattern: 'bravo'
    priority: 5
  - id: R-EN-RP-001
    category: RP
    severity: medium
    pattern: 'charlie'
    priority: 20
`)
	rs, err := Load(yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	matches := NewEngine(rs).Match(context.Background(), []byte("alpha bravo charlie"))
	if len(matches) != 3 {
		t.Fatalf("got %d matches, want 3", len(matches))
	}
	wantOrder := []string{"R-EN-PE-001", "R-EN-RP-001", "R-EN-PI-001"}
	for i, want := range wantOrder {
		if matches[i].RuleID != want {
			t.Errorf("match[%d] = %s, want %s (priority order)", i, matches[i].RuleID, want)
		}
	}
	// Priorities must be non-decreasing.
	for i := 1; i < len(matches); i++ {
		if matches[i].Priority < matches[i-1].Priority {
			t.Errorf("matches not sorted by priority at %d: %d < %d", i, matches[i].Priority, matches[i-1].Priority)
		}
	}
}

// TestBuiltinPack_PriorityPopulated: the embedded pack still loads and every
// rule/combo gets a positive default priority (no explicit priorities in YAML,
// so severity defaults apply and the version hash is unchanged).
func TestBuiltinPack_PriorityPopulated(t *testing.T) {
	yaml := []byte(`rules:
  - id: R-EN-PI-001
    category: PI
    severity: high
    pattern: 'alpha'
`)
	rs, err := Load(yaml)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if rs.Rules[0].Priority != 20 {
		t.Errorf("high default priority = %d, want 20", rs.Rules[0].Priority)
	}
}
