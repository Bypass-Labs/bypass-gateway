package judge

import "errors"

// Sentinel errors. All judge failure modes are errors.Is-matchable
// against one of these, so callers can branch on the typed sentinel
// without parsing strings. Evaluate never returns an error directly
// (see judge.go), but the parser, breaker, and rate limiter use these
// internally for structured logging and tests.
var (
	ErrJudgeConfig          = errors.New("judge: config")
	ErrJudgeParse           = errors.New("judge: response parse failed")
	ErrJudgeTimeout         = errors.New("judge: request timeout")
	ErrJudgeUpstream        = errors.New("judge: upstream error")
	ErrJudgeBudgetExhausted = errors.New("judge: daily budget exhausted")
	ErrJudgeRateLimited     = errors.New("judge: per-replica rate limited")
	ErrJudgeCircuitOpen     = errors.New("judge: circuit breaker open")
	ErrJudgeRandomness      = errors.New("judge: crypto/rand failure")
	ErrJudgeSchemaViolation = errors.New("judge: schema violation")
	ErrJudgeToolCallsForbid = errors.New("judge: tool_calls forbidden in response")
	ErrJudgeTrailingContent = errors.New("judge: trailing content after json object")
	ErrJudgeContentTooLarge = errors.New("judge: response content exceeds limit")
	ErrJudgeUnknownReason   = errors.New("judge: reason word not in closed enum")
	ErrJudgeUnknownVerdict  = errors.New("judge: verdict word not in closed enum")
)
