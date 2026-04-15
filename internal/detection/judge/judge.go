package judge

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/aifw/aifw/internal/llmclient"
)

// Verdict is the judge's decision. The detector maps Block/Allow to
// hard policy outcomes; Unknown signals the detector to apply its
// fallback rule.
type Verdict uint8

const (
	VerdictBlock   Verdict = 1
	VerdictAllow   Verdict = 2
	VerdictUnknown Verdict = 3
)

// Decision is the public output of Evaluate.
type Decision struct {
	Verdict Verdict
	Reason  JudgeReason
	Latency time.Duration
}

// Config configures a Judge. The Client is required; defaults apply
// to every other field.
type Config struct {
	Client *llmclient.Client

	Model            string
	Temperature      float64
	Seed             int64
	MaxRPS           int
	MaxDailyRequests int64
	MaxDailySpendUSD float64
	PricePerCallUSD  float64
	RequestTimeout   time.Duration
	BreakerThreshold int
	BreakerWindow    time.Duration
	BreakerCooldown  time.Duration

	// Test hooks. Both default to crypto/rand.Reader and time.Now.
	Clock      func() time.Time
	Randomness io.Reader

	Logger *slog.Logger
}

// Judge is the Tier-2 LLM judge. Construct via New; the zero value is
// not usable.
type Judge struct {
	client  *llmclient.Client
	model   string
	timeout time.Duration
	clock   func() time.Time
	rand    io.Reader
	logger  *slog.Logger
	limiter *rateLimiter
	breaker *breaker
}

// New builds a Judge from the given config. Validates required fields
// and applies the documented defaults.
func New(cfg Config) (*Judge, error) {
	if cfg.Client == nil {
		return nil, fmt.Errorf("%w: Client is required", ErrJudgeConfig)
	}
	model := cfg.Model
	if model == "" {
		model = "llama-3.1-8b-instant"
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 800 * time.Millisecond
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	rnd := cfg.Randomness
	if rnd == nil {
		rnd = rand.Reader
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	limiter := newRateLimiter(
		cfg.MaxRPS,
		cfg.MaxDailyRequests,
		cfg.MaxDailySpendUSD,
		cfg.PricePerCallUSD,
		clock,
	)
	br := newBreaker(
		cfg.BreakerThreshold,
		cfg.BreakerWindow,
		cfg.BreakerCooldown,
		clock,
	)
	return &Judge{
		client:  cfg.Client,
		model:   model,
		timeout: timeout,
		clock:   clock,
		rand:    rnd,
		logger:  logger,
		limiter: limiter,
		breaker: br,
	}, nil
}

// Close releases resources. Idempotent.
func (j *Judge) Close() error { return nil }

// Evaluate runs one judge call against the upstream. NEVER returns an
// error: every failure mode collapses to Decision{Verdict: Unknown}
// with a typed JudgeReason so the detector hot-path stays branchless.
func (j *Judge) Evaluate(ctx context.Context, normalized string) Decision {
	start := j.clock()
	defer func() {
		_ = start // latency captured below
	}()
	// 1. Rate limit / budget cap.
	switch j.limiter.allow() {
	case limitRPSExceeded:
		// Local overload also counts as a breaker failure so a sustained
		// burst will trip and shed load.
		j.breaker.reportFailure(false)
		return Decision{Verdict: VerdictUnknown, Reason: JudgeReasonRateLimited, Latency: j.clock().Sub(start)}
	case limitDailyRequestsExceeded, limitDailySpendExceeded:
		// Sticky-open the breaker until next UTC midnight.
		j.breaker.tripUntil(j.limiter.nextDayStart())
		return Decision{Verdict: VerdictUnknown, Reason: JudgeReasonBudgetExhausted, Latency: j.clock().Sub(start)}
	}
	// 2. Circuit breaker.
	admit, isProbe := j.breaker.allow()
	if !admit {
		return Decision{Verdict: VerdictUnknown, Reason: JudgeReasonBreakerOpen, Latency: j.clock().Sub(start)}
	}
	// 3. Build hardened prompt with fresh randomness.
	delim, err := newDelimiter(j.rand)
	if err != nil {
		j.breaker.reportFailure(isProbe)
		return Decision{Verdict: VerdictUnknown, Reason: JudgeReasonRandomnessFailure, Latency: j.clock().Sub(start)}
	}
	nonce, err := newNonce(j.rand)
	if err != nil {
		j.breaker.reportFailure(isProbe)
		return Decision{Verdict: VerdictUnknown, Reason: JudgeReasonRandomnessFailure, Latency: j.clock().Sub(start)}
	}
	system, user := renderPrompt(nonce, delim, normalized)
	req := buildChatRequest(j.model, system, user)
	// 4. Issue the call under the deadline.
	cctx, cancel := context.WithTimeout(ctx, j.timeout)
	defer cancel()
	resp, err := j.client.ChatCompletions(cctx, req)
	if err != nil {
		j.breaker.reportFailure(isProbe)
		reason := JudgeReasonUpstreamError
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			reason = JudgeReasonUpstreamError
		}
		j.logger.LogAttrs(cctx, slog.LevelWarn, "judge.upstream_error",
			slog.String("err_class", classifyErr(err)),
		)
		return Decision{Verdict: VerdictUnknown, Reason: reason, Latency: j.clock().Sub(start)}
	}
	// 5. Strict parse.
	v, jr, perr := parseChatReply(resp)
	if perr != nil {
		j.breaker.reportFailure(isProbe)
		j.logger.LogAttrs(cctx, slog.LevelWarn, "judge.schema_violation",
			slog.String("err_class", classifyErr(perr)),
		)
		return Decision{Verdict: VerdictUnknown, Reason: JudgeReasonSchemaViolation, Latency: j.clock().Sub(start)}
	}
	j.breaker.reportSuccess(isProbe)
	return Decision{Verdict: v, Reason: jr, Latency: j.clock().Sub(start)}
}

// classifyErr returns a stable short identifier for a typed error. We
// log this string instead of the raw error message so attacker-
// controlled bytes that may have ridden up via the upstream payload
// never enter the log stream.
func classifyErr(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, ErrJudgeParse):
		return "parse"
	case errors.Is(err, ErrJudgeToolCallsForbid):
		return "tool_calls_forbidden"
	case errors.Is(err, ErrJudgeContentTooLarge):
		return "content_too_large"
	case errors.Is(err, ErrJudgeTrailingContent):
		return "trailing_content"
	case errors.Is(err, ErrJudgeUnknownVerdict):
		return "unknown_verdict_word"
	case errors.Is(err, ErrJudgeUnknownReason):
		return "unknown_reason_word"
	case errors.Is(err, ErrJudgeSchemaViolation):
		return "schema_violation"
	case errors.Is(err, llmclient.ErrUpstreamRateLimited):
		return "upstream_429"
	case errors.Is(err, llmclient.ErrUpstreamUnavailable):
		return "upstream_5xx"
	case errors.Is(err, llmclient.ErrUpstreamInvalidResponse):
		return "upstream_invalid"
	}
	return "other"
}
