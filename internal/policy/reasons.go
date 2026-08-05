package policy

// ReasonCode is a closed enum of decision reasons. These values are a
// CONTRACT with Slice 3 audit and Slice 6 admin UI — renames are breaking.
// Additions are backwards-compatible.
type ReasonCode string

const (
	ReasonAllow                ReasonCode = "allow"
	ReasonIdentityInvalid      ReasonCode = "identity_invalid"
	ReasonRoleUnknown          ReasonCode = "role_unknown"
	ReasonRoleNoActive         ReasonCode = "role_no_active"
	ReasonABACFiltered         ReasonCode = "abac_when_false"
	ReasonModelDenied          ReasonCode = "model_denied"
	ReasonToolDeniedExplicit   ReasonCode = "tool_denied_explicit"
	ReasonToolDeniedDerived    ReasonCode = "tool_denied_derived"
	ReasonToolNotInCatalog     ReasonCode = "tool_not_in_catalog"
	ReasonToolNotAllowed       ReasonCode = "tool_not_allowed"
	ReasonToolsRequiredEmpty   ReasonCode = "tools_required_empty"
	ReasonTopicDenied          ReasonCode = "topic_denied"
	ReasonScopeDeniedExplicit  ReasonCode = "scope_denied_explicit"
	ReasonScopeNoAllowMatch    ReasonCode = "scope_no_allow_match"
	ReasonScopeEmptyInterp     ReasonCode = "scope_empty_interpolation"
	ReasonScopeCrossTenant     ReasonCode = "scope_cross_tenant"
	ReasonScopeInvalidResource ReasonCode = "scope_invalid_resource"
	ReasonBudgetExhausted      ReasonCode = "budget_exhausted"
	ReasonModeShadow           ReasonCode = "mode_shadow"
	ReasonModeMonitor          ReasonCode = "mode_monitor"
	ReasonEnumArgRejected      ReasonCode = "enum_arg_rejected"

	// Slice 3 — detection.
	ReasonDetectionBlocked           ReasonCode = "detection_blocked"
	ReasonDetectionSessionEscalation ReasonCode = "detection_session_escalation"
	ReasonDetectionSanitizerBlocked  ReasonCode = "detection_sanitizer_blocked"
	ReasonDetectionCanaryLeak        ReasonCode = "detection_canary_leak"
	ReasonDetectionOversize          ReasonCode = "detection_oversize"
	ReasonDetectionInvalidUTF8       ReasonCode = "detection_invalid_utf8"
	ReasonPIIBlocked                 ReasonCode = "pii_blocked"
	ReasonPIILogged                  ReasonCode = "pii_logged"
	ReasonPIIRedacted                ReasonCode = "pii_redacted"

	// Slice 7 — Tier-2 LLM judge.
	//
	// Only two reasons are emitted by the detector today. A third code
	// (judge_degraded_fail_closed) was specified in the Slice 7 plan but
	// is unreachable: fail_closed rules short-circuit to block BEFORE
	// the judge is consulted, so the degraded-fail-closed transition
	// never fires. Reintroducing it would require weakening fail_closed
	// semantics (letting the judge second-guess obvious injection
	// matches), which is a security regression. If a future slice
	// introduces a path where the judge is consulted for fail_closed
	// rules, add the reason code back.
	ReasonJudgeBlocked     ReasonCode = "judge_blocked"
	ReasonJudgeUnavailable ReasonCode = "judge_unavailable"
)

// Validate returns nil if the reason is in the closed enum.
//
// Implemented as a switch (not a map lookup) so the closed enum lives
// only in the const block above — no package-level mutable state.
func (r ReasonCode) Validate() error {
	switch r {
	case ReasonAllow, ReasonIdentityInvalid, ReasonRoleUnknown,
		ReasonRoleNoActive, ReasonABACFiltered, ReasonModelDenied,
		ReasonToolDeniedExplicit, ReasonToolDeniedDerived,
		ReasonToolNotInCatalog, ReasonToolNotAllowed,
		ReasonToolsRequiredEmpty, ReasonTopicDenied,
		ReasonScopeDeniedExplicit, ReasonScopeNoAllowMatch,
		ReasonScopeEmptyInterp, ReasonScopeCrossTenant,
		ReasonScopeInvalidResource, ReasonBudgetExhausted,
		ReasonModeShadow, ReasonModeMonitor, ReasonEnumArgRejected,
		ReasonDetectionBlocked, ReasonDetectionSessionEscalation,
		ReasonDetectionSanitizerBlocked, ReasonDetectionCanaryLeak,
		ReasonDetectionOversize, ReasonDetectionInvalidUTF8,
		ReasonPIIBlocked, ReasonPIILogged, ReasonPIIRedacted,
		ReasonJudgeBlocked, ReasonJudgeUnavailable:
		return nil
	}
	return ErrInvalidArgument
}
