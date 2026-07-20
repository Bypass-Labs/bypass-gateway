package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/audit"
)

const defaultRunApplicationID = "chatgpt"

// runApplicationDecision keeps the /api/run contract explicit about both the
// requested inventory identity and the service/domain selected by policy.
type runApplicationDecision struct {
	ApplicationID string                        `json:"application_id"`
	Mode          applicationpolicy.Mode        `json:"mode"`
	Disposition   applicationpolicy.Disposition `json:"disposition"`
	ReasonCode    string                        `json:"reason_code"`
	PolicyVersion string                        `json:"policy_version"`
	ServiceID     string                        `json:"service_id,omitempty"`
	ServiceDomain string                        `json:"service_domain,omitempty"`
	Intent        applicationpolicy.Intent      `json:"intent"`
	Listed        bool                          `json:"listed"`
	Matched       bool                          `json:"matched"`
}

type runLifecyclePolicyEvaluation struct {
	PolicyVersion       string
	Application         runApplicationDecision
	RuleOutcomes        []runtimeRuleOutcome
	EffectiveRuleAction ruleAction
}

func (s *demoServer) evaluateRunLifecyclePolicy(
	ctx context.Context,
	applicationID string,
	roles []string,
	prompt string,
	managedMatches []string,
) (runLifecyclePolicyEvaluation, error) {
	applicationID = strings.ToLower(strings.TrimSpace(applicationID))
	if !validPolicyIdentifier(applicationID, 128) {
		return runLifecyclePolicyEvaluation{}, fmt.Errorf("invalid application id")
	}
	if s == nil || s.rt == nil || s.rt.policyStore == nil {
		return runLifecyclePolicyEvaluation{}, fmt.Errorf("tenant policy is unavailable")
	}

	snapshot, err := s.rt.policyStore.Snapshot(ctx, demoTenant)
	if err != nil {
		return runLifecyclePolicyEvaluation{}, fmt.Errorf("load tenant policy: %w", err)
	}
	tools, err := s.policyTools(ctx, demoTenant)
	if err != nil {
		return runLifecyclePolicyEvaluation{}, fmt.Errorf("load application inventory: %w", err)
	}
	applications, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		return runLifecyclePolicyEvaluation{}, fmt.Errorf("build application policy: %w", err)
	}

	host := unlistedRunApplicationHost(applications.Services)
	canonicalID := applicationID
	for _, tool := range tools {
		if strings.EqualFold(tool.ID, applicationID) {
			canonicalID = tool.ID
			host = tool.Domain
			break
		}
	}
	decision, err := applicationpolicy.Evaluate(applications, host)
	if err != nil {
		return runLifecyclePolicyEvaluation{}, fmt.Errorf("evaluate application policy: %w", err)
	}

	outcomes := evaluatePolicyRules(snapshot.Document, runtimeRuleContext{
		ApplicationID:  canonicalID,
		Roles:          append([]string(nil), roles...),
		Text:           prompt,
		ManagedMatches: append([]string(nil), managedMatches...),
	})
	return runLifecyclePolicyEvaluation{
		PolicyVersion: snapshot.Version,
		Application: runApplicationDecision{
			ApplicationID: canonicalID,
			Mode:          applications.Mode,
			Disposition:   decision.Disposition,
			ReasonCode:    decision.ReasonCode,
			PolicyVersion: decision.PolicyVersion,
			ServiceID:     decision.ServiceID,
			ServiceDomain: decision.ServiceDomain,
			Intent:        decision.Intent,
			Listed:        decision.Listed,
			Matched:       decision.Matched,
		},
		RuleOutcomes:        outcomes,
		EffectiveRuleAction: effectiveRuntimeRuleAction(outcomes),
	}, nil
}

// Unknown application IDs still need applicationpolicy's exact allowlist and
// denylist semantics. Pick a reserved hostname that cannot match any current
// service or alias instead of treating an unknown ID as a malformed request.
func unlistedRunApplicationHost(services []applicationpolicy.Service) string {
	for suffix := 0; ; suffix++ {
		candidate := fmt.Sprintf("run-unlisted-%d.invalid", suffix)
		matched := false
		for _, service := range services {
			for _, domain := range append([]string{service.Domain}, service.Aliases...) {
				if candidate == domain || strings.HasSuffix(candidate, "."+domain) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if !matched {
			return candidate
		}
	}
}

// lockedRunDetectedRules retains only detector matches outside the managed
// catalog, which tenant lifecycle policy cannot represent. Every known managed
// match (including one with a former fail_closed default marker) is represented
// by a runtime outcome instead, preventing disabled rules from leaking into
// response and audit evidence as if they had been enforced.
func lockedRunDetectedRules(detected []string) []string {
	locked := make([]string, 0, len(detected))
	for _, id := range detected {
		_, _, managed := managedRuleDefinition(id)
		if !managed {
			locked = append(locked, id)
		}
	}
	return locked
}

// runDetectorBlockLocked reports whether a detector block lacks an applicable
// tenant-managed lifecycle control. Blocks without rule IDs are produced by
// normalization failures; unknown IDs and session escalation cannot be
// overridden by managed-rule controls. Known managed IDs always defer to the
// published status/action, regardless of their pack default marker.
func runDetectorBlockLocked(detected []string, sessionEscalated bool) bool {
	if sessionEscalated || len(detected) == 0 {
		return true
	}
	for _, id := range detected {
		_, _, managed := managedRuleDefinition(id)
		if !managed {
			return true
		}
	}
	return false
}

func mergeRunMatchedRules(detected []string, outcomes []runtimeRuleOutcome) []string {
	seen := make(map[string]struct{}, len(detected)+len(outcomes))
	merged := make([]string, 0, len(detected)+len(outcomes))
	for _, id := range detected {
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		merged = append(merged, id)
	}
	for _, outcome := range outcomes {
		if _, exists := seen[outcome.RuleID]; exists {
			continue
		}
		seen[outcome.RuleID] = struct{}{}
		merged = append(merged, outcome.RuleID)
	}
	return merged
}

func runRuleOutcomeIDs(outcomes []runtimeRuleOutcome) []string {
	ids := make([]string, 0, len(outcomes))
	for _, outcome := range outcomes {
		ids = append(ids, outcome.RuleID)
	}
	return ids
}

func auditRuleOutcomes(outcomes []runtimeRuleOutcome) []audit.RuleOutcome {
	if len(outcomes) == 0 {
		return nil
	}
	result := make([]audit.RuleOutcome, 0, len(outcomes))
	for _, outcome := range outcomes {
		result = append(result, audit.RuleOutcome{
			RuleID:           outcome.RuleID,
			RuleVersion:      outcome.RuleVersion,
			ConfiguredAction: string(outcome.ConfiguredAction),
			EffectiveAction:  string(outcome.EffectiveAction),
			Outcome:          outcome.Outcome,
			OverrideApplied:  outcome.OverrideApplied,
		})
	}
	return result
}

func blockingRunOutcomeMatchesDetected(outcomes []runtimeRuleOutcome, detected []string) bool {
	matched := make(map[string]struct{}, len(detected))
	for _, id := range detected {
		matched[id] = struct{}{}
	}
	for _, outcome := range outcomes {
		if outcome.EffectiveAction == ruleActionBlock {
			if _, ok := matched[outcome.RuleID]; ok {
				return true
			}
		}
	}
	return false
}
