package main

import "testing"

// TestEffectiveRuntimeRuleAction_Priority pins the priority-based conflict
// resolution and its non-negotiable fail-closed floor.
func TestEffectiveRuntimeRuleAction_Priority(t *testing.T) {
	mk := func(id string, action ruleAction, priority int, locked bool) runtimeRuleOutcome {
		return runtimeRuleOutcome{RuleID: id, EffectiveAction: action, Priority: priority, Locked: locked}
	}

	cases := []struct {
		name     string
		outcomes []runtimeRuleOutcome
		want     ruleAction
	}{
		{
			name:     "single monitor",
			outcomes: []runtimeRuleOutcome{mk("a", ruleActionMonitor, 30, false)},
			want:     ruleActionMonitor,
		},
		{
			name: "higher-priority monitor preempts lower-priority non-locked block",
			outcomes: []runtimeRuleOutcome{
				mk("mon", ruleActionMonitor, 5, false),
				mk("blk", ruleActionBlock, 40, false),
			},
			want: ruleActionMonitor,
		},
		{
			name: "higher-priority block wins over lower-priority monitor",
			outcomes: []runtimeRuleOutcome{
				mk("blk", ruleActionBlock, 10, false),
				mk("mon", ruleActionMonitor, 30, false),
			},
			want: ruleActionBlock,
		},
		{
			name: "FLOOR: locked block cannot be preempted by higher-priority monitor",
			outcomes: []runtimeRuleOutcome{
				mk("mon", ruleActionMonitor, 1, false),
				mk("failclosed", ruleActionBlock, 99, true),
			},
			want: ruleActionBlock,
		},
		{
			name: "equal priority: block wins over monitor (safety tie-break)",
			outcomes: []runtimeRuleOutcome{
				mk("mon", ruleActionMonitor, 20, false),
				mk("blk", ruleActionBlock, 20, false),
			},
			want: ruleActionBlock,
		},
		{
			name:     "no outcomes",
			outcomes: nil,
			want:     "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := effectiveRuntimeRuleAction(tc.outcomes); got != tc.want {
				t.Errorf("effectiveRuntimeRuleAction = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestRuleDefaultPriority confirms custom-rule severity strings map onto the
// same priority scale as managed rules (higher severity = higher priority).
func TestRuleDefaultPriority(t *testing.T) {
	if ruleDefaultPriority("critical") >= ruleDefaultPriority("high") ||
		ruleDefaultPriority("high") >= ruleDefaultPriority("medium") ||
		ruleDefaultPriority("medium") >= ruleDefaultPriority("low") {
		t.Errorf("severity priority ordering broken: crit=%d high=%d med=%d low=%d",
			ruleDefaultPriority("critical"), ruleDefaultPriority("high"),
			ruleDefaultPriority("medium"), ruleDefaultPriority("low"))
	}
}
