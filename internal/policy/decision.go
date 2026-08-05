package policy

import (
	"log/slog"

	"github.com/aifw/aifw/internal/tenant"
)

// Verdict is the binary allow/block outcome. Mode handling is Slice 4's
// concern; Evaluate never downgrades block → log based on mode.
type Verdict int

const (
	VerdictAllow Verdict = iota
	VerdictBlock
)

// String returns a stable label used by tests and LogValue.
func (v Verdict) String() string {
	if v == VerdictAllow {
		return "allow"
	}
	return "block"
}

// Decision is the request-phase result of Engine.Evaluate.
//
// Decision deliberately has no free-text Reason field — every denial carries
// a typed ReasonCode. TestDecision_NoFreeTextReason enforces this via
// reflection.
type Decision struct {
	Verdict        Verdict
	ReasonCodes    []ReasonCode
	Role           string   // display name; may be a non-resolvable "synthetic:..." label
	Roles          []string // real active role names — pass THESE to AuthorizeToolCall
	PolicyVersion  string
	CatalogVersion string
	VerdictSource  string
	AllowedTools   []string
	StrippedTools  []string
	AppliedRules   []string
	Budgets        Budgets
	Mode           tenant.Mode
	PIIPolicy      tenant.PIIPolicy
}

// LogValue redacts any PII-adjacent details. Tool names are not PII; arg
// resource scopes are not copied here because they may embed identity subs.
func (d *Decision) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("verdict", d.Verdict.String()),
		slog.Any("reason_codes", d.ReasonCodes),
		slog.String("role", d.Role),
		slog.String("policy_version", d.PolicyVersion),
		slog.String("catalog_version", d.CatalogVersion),
		slog.String("verdict_source", d.VerdictSource),
		slog.Int("allowed_tools_count", len(d.AllowedTools)),
		slog.Int("stripped_tools_count", len(d.StrippedTools)),
		slog.String("mode", string(d.Mode)),
		slog.String("pii_policy", string(d.PIIPolicy)),
	)
}

// ToolAuthDecision is the response-phase result of Engine.AuthorizeToolCall.
type ToolAuthDecision struct {
	Verdict        Verdict
	ReasonCodes    []ReasonCode
	Role           string
	PolicyVersion  string
	CatalogVersion string
	VerdictSource  string
	MatchedScopes  []string
	MissingScopes  []string
}

// LogValue emits counts, not scope contents.
func (d *ToolAuthDecision) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("verdict", d.Verdict.String()),
		slog.Any("reason_codes", d.ReasonCodes),
		slog.String("role", d.Role),
		slog.String("policy_version", d.PolicyVersion),
		slog.String("catalog_version", d.CatalogVersion),
		slog.String("verdict_source", d.VerdictSource),
		slog.Int("matched_scopes_count", len(d.MatchedScopes)),
		slog.Int("missing_scopes_count", len(d.MissingScopes)),
	)
}
