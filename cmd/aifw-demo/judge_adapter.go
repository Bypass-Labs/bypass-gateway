package main

import (
	"context"

	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/detection/judge"
)

// demoJudgeAdapter is the cmd/aifw-demo binding from a *judge.Judge to
// the detection.Judge interface. Identical in shape to the production
// adapter in cmd/aifw, kept separate so the two main packages do not
// share types.
type demoJudgeAdapter struct{ j *judge.Judge }

func (a demoJudgeAdapter) Evaluate(ctx context.Context, normalized string) detection.JudgeDecision {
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
