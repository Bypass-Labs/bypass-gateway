package main

import (
	"testing"

	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

// Every managed detector must decompose into human-readable signals so the
// dashboard can show exactly what each rule does — no black-box rules.
func TestEveryManagedRuleHasSignals(t *testing.T) {
	rs := builtin.MustLoad()
	for _, rule := range rs.Rules {
		if len(managedRuleSignalsFor(rule.ID)) == 0 {
			t.Errorf("signature rule %s has no signal decomposition", rule.ID)
		}
	}
	for _, combo := range rs.Combos {
		signals := managedRuleSignalsFor(combo.ID)
		if len(signals) != len(combo.All) {
			t.Errorf("combo %s: want %d derived signals, got %d", combo.ID, len(combo.All), len(signals))
		}
	}
	// And no stale curated entries for rules that no longer exist.
	known := map[string]bool{}
	for _, rule := range rs.Rules {
		known[rule.ID] = true
	}
	for id := range managedRuleSignals {
		if !known[id] {
			t.Errorf("curated signals for unknown rule %s", id)
		}
	}
}
