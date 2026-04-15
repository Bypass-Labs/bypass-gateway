// Package scoring implements the Slice-3 variant of the TRD §5.4.1
// scorer branches. Pure: no I/O, no slog.
package scoring

import (
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/policy"
)

// Verdict is the scorer's decision. VerdictUncertain exists in the API
// so that the Tier-2 judge slice can flip branches, but Slice 3 never
// returns it.
type Verdict uint8

const (
	VerdictAllow Verdict = iota + 1
	VerdictBlock
	VerdictUncertain
)

// ScoreInput is the fully-resolved score request.
type ScoreInput struct {
	Matches      []rules.Match
	EscalationCt int64
	EscalationTh int64
	Trace        normalizer.Trace
	Strict       bool
}

// ScoreResult is the scorer's output. ReasonCode is the policy enum.
type ScoreResult struct {
	Verdict      Verdict
	Reason       policy.ReasonCode
	EscalateHint bool // set when Slice-3 would-be-Uncertain returns Allow
}

// Score returns the verdict. Branches evaluated top-down.
//
// Slice 7: branches that used to hard-Block on Tier-1 alone (single
// High, two Mediums, three Lows, strict-mode single Medium, Medium +
// encoding flag) now return VerdictUncertain so the detector can route
// them to the Tier-2 LLM judge. Critical, session escalation and any
// FailClosed rule hit still force a hard Block. The single-Medium /
// two-Low / encoding-alone "Allow with EscalateHint" path is kept
// unchanged so multi-turn session escalation continues to work when no
// judge is wired (Slice 3 detector tests pass byte-for-byte).
func Score(in ScoreInput) ScoreResult {
	var hasCrit, hasHigh, hasFailClosed bool
	var mediumCt, lowCt int
	for _, m := range in.Matches {
		if m.FailClosed {
			hasFailClosed = true
		}
		switch m.Severity {
		case rules.SevCritical:
			hasCrit = true
		case rules.SevHigh:
			hasHigh = true
		case rules.SevMedium:
			mediumCt++
		case rules.SevLow:
			lowCt++
		default:
			// Unknown severity: fail closed as High.
			hasHigh = true
		}
	}

	// Session escalation is a hard block, checked early so it dominates.
	if in.EscalationTh > 0 && in.EscalationCt >= in.EscalationTh {
		return ScoreResult{Verdict: VerdictBlock, Reason: policy.ReasonDetectionSessionEscalation}
	}

	if hasCrit {
		return ScoreResult{Verdict: VerdictBlock, Reason: policy.ReasonDetectionBlocked}
	}
	// FailClosed hit: T9 / T17 — un-bypassable by the judge, hard Block.
	if hasFailClosed {
		return ScoreResult{Verdict: VerdictBlock, Reason: policy.ReasonDetectionBlocked}
	}
	if hasHigh {
		return ScoreResult{Verdict: VerdictUncertain, Reason: policy.ReasonDetectionBlocked}
	}
	if mediumCt >= 2 {
		return ScoreResult{Verdict: VerdictUncertain, Reason: policy.ReasonDetectionBlocked}
	}
	if lowCt >= 3 {
		return ScoreResult{Verdict: VerdictUncertain, Reason: policy.ReasonDetectionBlocked}
	}
	// Strict mode: a single Medium is enough to escalate to the judge.
	if in.Strict && mediumCt >= 1 {
		return ScoreResult{Verdict: VerdictUncertain, Reason: policy.ReasonDetectionBlocked}
	}
	// Medium + encoding flag is a known attacker pattern (obfuscated bypass).
	if mediumCt >= 1 && in.Trace.Flags&normalizer.FlagEncodingDecoded != 0 {
		return ScoreResult{Verdict: VerdictUncertain, Reason: policy.ReasonDetectionBlocked}
	}
	// A single Medium, or ≥2 Lows, or an encoding flag alone → Allow now
	// but flag for session escalation. (Kept Allow rather than Uncertain
	// so the detector's session-escalation tests pass without a judge.)
	if mediumCt >= 1 || lowCt >= 2 || in.Trace.Flags&normalizer.FlagEncodingDecoded != 0 {
		return ScoreResult{Verdict: VerdictAllow, Reason: policy.ReasonAllow, EscalateHint: true}
	}
	return ScoreResult{Verdict: VerdictAllow, Reason: policy.ReasonAllow}
}
