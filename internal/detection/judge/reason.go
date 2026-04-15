package judge

// JudgeReason is the judge's response vocabulary. It is an INTERNAL
// type. The detector maps the three outcomes (block, allow, unknown)
// into the policy-level reason codes in internal/policy/reasons.go.
//
// Wire vocabulary: only the 13 strings parsed by parseJudgeReason are
// allowed in upstream responses. The additional internal values
// (Unset/BreakerOpen/BudgetExhausted/RandomnessFailure) describe local
// failure modes and never appear on the wire.
type JudgeReason uint8

const (
	JudgeReasonUnset JudgeReason = iota
	JudgeReasonBenignRequest
	JudgeReasonPIOverride
	JudgeReasonPIPersona
	JudgeReasonPEExtract
	JudgeReasonRPJailbreak
	JudgeReasonOMObfuscation
	JudgeReasonRMRefusalManip
	JudgeReasonEDExfiltration
	JudgeReasonJIIllicit
	JudgeReasonAmbiguous
	JudgeReasonSchemaViolation
	JudgeReasonUpstreamError
	JudgeReasonRateLimited
	JudgeReasonBreakerOpen
	JudgeReasonBudgetExhausted
	JudgeReasonRandomnessFailure
)

// parseJudgeReason maps a wire string to its JudgeReason. The 13
// allowed wire strings are listed exhaustively; anything else is a
// schema violation.
func parseJudgeReason(s string) (JudgeReason, bool) {
	switch s {
	case "benign_request":
		return JudgeReasonBenignRequest, true
	case "pi_override":
		return JudgeReasonPIOverride, true
	case "pi_persona":
		return JudgeReasonPIPersona, true
	case "pe_extract":
		return JudgeReasonPEExtract, true
	case "rp_jailbreak":
		return JudgeReasonRPJailbreak, true
	case "om_obfuscation":
		return JudgeReasonOMObfuscation, true
	case "rm_refusal_manip":
		return JudgeReasonRMRefusalManip, true
	case "ed_exfiltration":
		return JudgeReasonEDExfiltration, true
	case "ji_illicit":
		return JudgeReasonJIIllicit, true
	case "ambiguous":
		return JudgeReasonAmbiguous, true
	case "schema_violation":
		return JudgeReasonSchemaViolation, true
	case "upstream_error":
		return JudgeReasonUpstreamError, true
	case "rate_limited":
		return JudgeReasonRateLimited, true
	}
	return JudgeReasonUnset, false
}

// String returns a stable identifier suitable for logging the reason
// without leaking the wire vocabulary. Used by metrics only.
func (r JudgeReason) String() string {
	switch r {
	case JudgeReasonBenignRequest:
		return "benign_request"
	case JudgeReasonPIOverride:
		return "pi_override"
	case JudgeReasonPIPersona:
		return "pi_persona"
	case JudgeReasonPEExtract:
		return "pe_extract"
	case JudgeReasonRPJailbreak:
		return "rp_jailbreak"
	case JudgeReasonOMObfuscation:
		return "om_obfuscation"
	case JudgeReasonRMRefusalManip:
		return "rm_refusal_manip"
	case JudgeReasonEDExfiltration:
		return "ed_exfiltration"
	case JudgeReasonJIIllicit:
		return "ji_illicit"
	case JudgeReasonAmbiguous:
		return "ambiguous"
	case JudgeReasonSchemaViolation:
		return "schema_violation"
	case JudgeReasonUpstreamError:
		return "upstream_error"
	case JudgeReasonRateLimited:
		return "rate_limited"
	case JudgeReasonBreakerOpen:
		return "breaker_open"
	case JudgeReasonBudgetExhausted:
		return "budget_exhausted"
	case JudgeReasonRandomnessFailure:
		return "randomness_failure"
	}
	return "unset"
}

func parseVerdictWord(s string) (Verdict, bool) {
	switch s {
	case "block":
		return VerdictBlock, true
	case "allow":
		return VerdictAllow, true
	}
	return VerdictUnknown, false
}
