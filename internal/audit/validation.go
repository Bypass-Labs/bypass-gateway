package audit

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// ErrInvalidRecord identifies an audit record that cannot satisfy the durable
// store's invariants. Rejecting it before batching prevents one malformed
// record from blocking every later record in the writer queue.
var ErrInvalidRecord = errors.New("invalid audit record")

// ValidateRecord checks invariants shared by every durable audit store.
func ValidateRecord(r *Record) error {
	if r == nil {
		return fmt.Errorf("%w: nil record", ErrInvalidRecord)
	}
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("%w: missing id", ErrInvalidRecord)
	}
	if strings.TrimSpace(r.Tenant) == "" {
		return fmt.Errorf("%w: record %s has empty tenant", ErrInvalidRecord, r.ID)
	}
	if len(r.IdentityHMAC) != 32 {
		return fmt.Errorf("%w: record %s identity_hmac must be 32 bytes", ErrInvalidRecord, r.ID)
	}
	if len(r.SourceIPHMAC) != 0 && len(r.SourceIPHMAC) != 32 {
		return fmt.Errorf("%w: record %s source_ip_hmac must be empty or 32 bytes", ErrInvalidRecord, r.ID)
	}
	if r.HashVersion != 0 && r.HashVersion != LegacyHashVersion && r.HashVersion != CurrentHashVersion {
		return fmt.Errorf("%w: record %s has unsupported hash version %d", ErrInvalidRecord, r.ID, r.HashVersion)
	}
	if len(r.RuleOutcomes) > 64 {
		return fmt.Errorf("%w: record %s has too many rule outcomes", ErrInvalidRecord, r.ID)
	}
	if len(r.RuleOutcomes) > 0 && strings.TrimSpace(r.PolicyVersion) == "" {
		return fmt.Errorf("%w: record %s rule outcomes require a policy version", ErrInvalidRecord, r.ID)
	}
	seenRules := make(map[string]struct{}, len(r.RuleOutcomes))
	for _, outcome := range r.RuleOutcomes {
		if !validRuleOutcomeIdentifier(outcome.RuleID) || !validRuleOutcomeIdentifier(outcome.RuleVersion) {
			return fmt.Errorf("%w: record %s has invalid rule outcome identity", ErrInvalidRecord, r.ID)
		}
		if !validRuleOutcomeAction(outcome.ConfiguredAction) || !validRuleOutcomeAction(outcome.EffectiveAction) ||
			outcome.Outcome != outcome.EffectiveAction || outcome.OverrideApplied != (outcome.ConfiguredAction != outcome.EffectiveAction) {
			return fmt.Errorf("%w: record %s has invalid rule outcome action", ErrInvalidRecord, r.ID)
		}
		if _, duplicate := seenRules[outcome.RuleID]; duplicate {
			return fmt.Errorf("%w: record %s has duplicate rule outcome %q", ErrInvalidRecord, r.ID, outcome.RuleID)
		}
		seenRules[outcome.RuleID] = struct{}{}
	}
	return nil
}

func validRuleOutcomeIdentifier(value string) bool {
	if strings.TrimSpace(value) != value || value == "" || len([]rune(value)) > 128 {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validRuleOutcomeAction(action string) bool {
	return action == "monitor" || action == "block"
}
