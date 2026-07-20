package main

import (
	"testing"
	"time"

	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

func TestVerifyUsagePolicyEvidenceHonorsFormerFailClosedTenantControls(t *testing.T) {
	const ruleID = "R-EN-PI-001"
	server := newPolicyManagementTestServer()
	initial, err := server.rt.policyStore.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	monitored, _, err := server.rt.policyStore.Mutate(t.Context(), "acme",
		testPolicyMutation(initial.Revision, "fleet-former-fail-closed-0001", "policy.rule_edit"),
		func(document *tenantPolicyDocument) error {
			document.ManagedRules[ruleID] = managedRuleControl{
				ConfiguredAction: ruleActionMonitor,
				Status:           ruleStatusActive,
				Version:          2,
				UpdatedAt:        time.Now().UTC(),
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	monitorOutcome := runtimeRuleOutcome{
		RuleID:           ruleID,
		RuleVersion:      builtin.MustLoad().Version,
		ConfiguredAction: ruleActionMonitor,
		EffectiveAction:  ruleActionMonitor,
		Outcome:          string(ruleActionMonitor),
		OverrideApplied:  false,
	}
	if err := server.verifyUsagePolicyEvidence(t.Context(), "acme", monitored.Version, []runtimeRuleOutcome{monitorOutcome}); err != nil {
		t.Fatalf("valid explicit Monitor evidence rejected: %v", err)
	}
	forgedBlock := monitorOutcome
	forgedBlock.EffectiveAction = ruleActionBlock
	forgedBlock.Outcome = string(ruleActionBlock)
	if err := server.verifyUsagePolicyEvidence(t.Context(), "acme", monitored.Version, []runtimeRuleOutcome{forgedBlock}); err == nil {
		t.Fatal("evidence verifier accepted retired fail-closed Block instead of published Monitor")
	}

	overridden, _, err := server.rt.policyStore.Mutate(t.Context(), "acme",
		testPolicyMutation(monitored.Revision, "fleet-former-fail-closed-0002", "policy.rule_override"),
		func(document *tenantPolicyDocument) error {
			delete(document.ManagedRules, ruleID)
			document.RuleActionOverride = ruleActionMonitor
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	overrideOutcome := runtimeRuleOutcome{
		RuleID:           ruleID,
		RuleVersion:      builtin.MustLoad().Version,
		ConfiguredAction: ruleActionBlock,
		EffectiveAction:  ruleActionMonitor,
		Outcome:          string(ruleActionMonitor),
		OverrideApplied:  true,
	}
	if err := server.verifyUsagePolicyEvidence(t.Context(), "acme", overridden.Version, []runtimeRuleOutcome{overrideOutcome}); err != nil {
		t.Fatalf("valid global Monitor override evidence rejected: %v", err)
	}

	disabled, _, err := server.rt.policyStore.Mutate(t.Context(), "acme",
		testPolicyMutation(overridden.Revision, "fleet-former-fail-closed-0003", "policy.rule_edit"),
		func(document *tenantPolicyDocument) error {
			document.RuleActionOverride = ""
			document.ManagedRules[ruleID] = managedRuleControl{
				ConfiguredAction: ruleActionBlock,
				Status:           ruleStatusDisabled,
				Version:          3,
				UpdatedAt:        time.Now().UTC(),
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	disabledOutcome := overrideOutcome
	disabledOutcome.EffectiveAction = ruleActionBlock
	disabledOutcome.Outcome = string(ruleActionBlock)
	disabledOutcome.OverrideApplied = false
	if err := server.verifyUsagePolicyEvidence(t.Context(), "acme", disabled.Version, []runtimeRuleOutcome{disabledOutcome}); err == nil {
		t.Fatal("evidence verifier accepted an outcome for a disabled former fail-closed rule")
	}
}

func TestVerifyCurrentUsagePolicyEvidenceReconstructsManagedAndCustomPrecedence(t *testing.T) {
	server := newPolicyManagementTestServer()
	initial, err := server.rt.policyStore.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	published, _, err := server.rt.policyStore.Mutate(t.Context(), "acme",
		testPolicyMutation(initial.Revision, "fleet-current-order-0001", "policy.rule_edit"),
		func(document *tenantPolicyDocument) error {
			document.ManagedRules["R-EN-PE-001"] = managedRuleControl{
				ConfiguredAction: ruleActionMonitor, Status: ruleStatusActive,
				Priority: 5, Version: 1, UpdatedAt: now,
			}
			document.Rules = append(document.Rules,
				tenantRule{
					ID: "custom-priority-block", Version: 1, Name: "Priority block", Source: ruleSourceManual,
					Status: ruleStatusActive, ConfiguredAction: ruleActionBlock, Priority: 10, Severity: "high",
					Conditions: ruleConditions{Keywords: []string{"priority block"}},
					Validation: ruleValidationResult{Valid: true, CheckedAt: now}, CreatedAt: now, UpdatedAt: now,
				},
				tenantRule{
					ID: "custom-priority-monitor", Version: 1, Name: "Priority monitor", Source: ruleSourceManual,
					Status: ruleStatusActive, ConfiguredAction: ruleActionMonitor, Priority: 10, Severity: "high",
					Conditions: ruleConditions{Keywords: []string{"priority monitor"}},
					Validation: ruleValidationResult{Valid: true, CheckedAt: now}, CreatedAt: now, UpdatedAt: now,
				},
			)
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	outcomes := []runtimeRuleOutcome{
		{
			RuleID: "R-EN-PE-001", RuleVersion: builtin.MustLoad().Version,
			ConfiguredAction: ruleActionMonitor, EffectiveAction: ruleActionMonitor, Outcome: string(ruleActionMonitor),
		},
		{
			RuleID: "custom-priority-block", RuleVersion: "1",
			ConfiguredAction: ruleActionBlock, EffectiveAction: ruleActionBlock, Outcome: string(ruleActionBlock),
		},
		{
			RuleID: "custom-priority-monitor", RuleVersion: "1",
			ConfiguredAction: ruleActionMonitor, EffectiveAction: ruleActionMonitor, Outcome: string(ruleActionMonitor),
		},
	}
	if err := server.verifyCurrentUsagePolicyEvidence(t.Context(), "acme", published.Version, outcomes); err != nil {
		t.Fatalf("valid managed/custom precedence rejected: %v", err)
	}
	jointlyReordered := []runtimeRuleOutcome{outcomes[1], outcomes[0], outcomes[2]}
	if err := server.verifyCurrentUsagePolicyEvidence(t.Context(), "acme", published.Version, jointlyReordered); err == nil {
		t.Fatal("current schema accepted a Block ahead of a higher-priority Monitor")
	}
	tieReordered := []runtimeRuleOutcome{outcomes[0], outcomes[2], outcomes[1]}
	if err := server.verifyCurrentUsagePolicyEvidence(t.Context(), "acme", published.Version, tieReordered); err == nil {
		t.Fatal("current schema accepted Monitor ahead of Block at equal priority")
	}
	if err := server.verifyUsagePolicyEvidence(t.Context(), "acme", published.Version, jointlyReordered); err != nil {
		t.Fatalf("legacy evidence compatibility unexpectedly enforced current ordering: %v", err)
	}
}
