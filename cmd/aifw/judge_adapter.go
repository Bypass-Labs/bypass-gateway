package main

import (
	"context"

	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/detection/judge"
)

// judgeAdapter satisfies detection.Judge using a *judge.Judge. The
// adapter lives in cmd/aifw (not in internal/detection) so the
// detection package never imports the judge package, and the judge
// package never imports the detection package — keeping the dependency
// graph acyclic.
type judgeAdapter struct{ j *judge.Judge }

func (a judgeAdapter) Evaluate(ctx context.Context, normalized string) detection.JudgeDecision {
	dec := a.j.Evaluate(ctx, normalized)
	switch dec.Verdict {
	case judge.VerdictBlock:
		return detection.JudgeDecision{Verdict: "block"}
	case judge.VerdictAllow:
		return detection.JudgeDecision{Verdict: "allow"}
	default:
		return detection.JudgeDecision{Verdict: "unknown"}
	}
}
