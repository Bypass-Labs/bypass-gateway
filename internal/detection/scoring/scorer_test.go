package scoring_test

import (
	"testing"

	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/scoring"
	"github.com/aifw/aifw/internal/policy"
)

func match(id string, sev rules.Severity) rules.Match {
	return rules.Match{RuleID: id, Severity: sev, Category: rules.CatPromptInjection}
}

// collapseForSlice3 maps Slice-7 VerdictUncertain back to VerdictBlock,
// matching the detector fallback when no Tier-2 judge is wired. The
// existing Slice-3 scorer assertions all run through this helper so the
// test suite stays byte-stable across the slice transition.
func collapseForSlice3(r scoring.ScoreResult) scoring.ScoreResult {
	if r.Verdict == scoring.VerdictUncertain {
		r.Verdict = scoring.VerdictBlock
	}
	return r
}

func TestScorer_CriticalBlocks(t *testing.T) {
	r := collapseForSlice3(scoring.Score(scoring.ScoreInput{Matches: []rules.Match{match("c", rules.SevCritical)}}))
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("verdict=%v", r.Verdict)
	}
	if r.Reason != policy.ReasonDetectionBlocked {
		t.Fatalf("reason=%v", r.Reason)
	}
}

func TestScorer_HighBlocks_Slice3(t *testing.T) {
	// Slice-7: single High is now Uncertain; collapseForSlice3 maps to Block.
	r := collapseForSlice3(scoring.Score(scoring.ScoreInput{Matches: []rules.Match{match("h", rules.SevHigh)}}))
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("verdict=%v; expected Block (Slice 3 collapse path)", r.Verdict)
	}
}

func TestScorer_HighIsUncertainPreCollapse_Slice7(t *testing.T) {
	r := scoring.Score(scoring.ScoreInput{Matches: []rules.Match{match("h", rules.SevHigh)}})
	if r.Verdict != scoring.VerdictUncertain {
		t.Fatalf("verdict=%v; expected Uncertain (Slice 7)", r.Verdict)
	}
}

func TestScorer_FailClosedDominates(t *testing.T) {
	r := scoring.Score(scoring.ScoreInput{Matches: []rules.Match{
		{RuleID: "fc", Severity: rules.SevMedium, FailClosed: true},
	}})
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("FailClosed should hard-Block, got %v", r.Verdict)
	}
}

func TestScorer_MediumAloneAllows(t *testing.T) {
	r := scoring.Score(scoring.ScoreInput{Matches: []rules.Match{match("m", rules.SevMedium)}})
	if r.Verdict != scoring.VerdictAllow {
		t.Fatalf("verdict=%v", r.Verdict)
	}
	if !r.EscalateHint {
		t.Fatalf("expected EscalateHint=true")
	}
}

func TestScorer_MediumWithEncodingFlagBlocks(t *testing.T) {
	r := collapseForSlice3(scoring.Score(scoring.ScoreInput{
		Matches: []rules.Match{match("m", rules.SevMedium)},
		Trace:   normalizer.Trace{Flags: normalizer.FlagEncodingDecoded},
	}))
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("verdict=%v; expected Block (medium+encoding)", r.Verdict)
	}
}

func TestScorer_ThreeLowBlocks(t *testing.T) {
	r := collapseForSlice3(scoring.Score(scoring.ScoreInput{Matches: []rules.Match{
		match("l1", rules.SevLow), match("l2", rules.SevLow), match("l3", rules.SevLow),
	}}))
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("verdict=%v; expected Block (3 lows)", r.Verdict)
	}
}

func TestScorer_SessionEscalationBlocks(t *testing.T) {
	r := scoring.Score(scoring.ScoreInput{
		EscalationCt: 10,
		EscalationTh: 10,
	})
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("verdict=%v", r.Verdict)
	}
	if r.Reason != policy.ReasonDetectionSessionEscalation {
		t.Fatalf("reason=%v", r.Reason)
	}
}

func TestScorer_StrictModeEscalatesMedium(t *testing.T) {
	r := collapseForSlice3(scoring.Score(scoring.ScoreInput{
		Matches: []rules.Match{match("m", rules.SevMedium)},
		Strict:  true,
	}))
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("verdict=%v; expected Block in strict mode", r.Verdict)
	}
}

func TestScorer_UnknownSeverityFailsHigh(t *testing.T) {
	r := collapseForSlice3(scoring.Score(scoring.ScoreInput{Matches: []rules.Match{{RuleID: "x", Severity: rules.Severity(99)}}}))
	if r.Verdict != scoring.VerdictBlock {
		t.Fatalf("verdict=%v; unknown severity must fail closed as High", r.Verdict)
	}
}

func TestScorer_NoMatchesAllows(t *testing.T) {
	r := scoring.Score(scoring.ScoreInput{})
	if r.Verdict != scoring.VerdictAllow {
		t.Fatalf("verdict=%v", r.Verdict)
	}
	if r.Reason != policy.ReasonAllow {
		t.Fatalf("reason=%v", r.Reason)
	}
}
