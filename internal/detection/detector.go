package detection

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync/atomic"
	"time"

	"github.com/aifw/aifw/internal/detection/cache"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/detection/scoring"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/sharedstore"
)

// DetectInput is the orchestrator's input. Everything the cache key and
// the scorer need is here.
type DetectInput struct {
	Tenant         string
	RoleID         string
	PolicyVersion  string
	CatalogVersion string
	RulesVersion   string // optional override; empty → use engine version
	Text           string
	Languages      []string
	StrictMode     bool
	SessionID      string
	Sub            string
}

// DetectResult is the detector's output.
type DetectResult struct {
	Verdict          string // "allow" | "block"
	ReasonCode       string
	MatchedRules     []string
	Flags            []string
	SessionEscalated bool
	FromCache        bool
	Trace            normalizer.Trace
}

// DetectorConfig bundles wiring for New.
type DetectorConfig struct {
	// RuleSet is optional; when nil the embedded builtin pack is used.
	RuleSet *rules.RuleSet
	// Store is required for session escalation. If nil, escalation is
	// disabled and Detect never blocks on escalation.
	Store sharedstore.Store
	// CacheCapacity defaults to 16384.
	CacheCapacity int
	// CacheTTL defaults to 60s.
	CacheTTL time.Duration
	// EscalationSalt is the HMAC salt for session keys.
	EscalationSalt []byte
	// EscalationThreshold overrides the default.
	EscalationThreshold int64
	// EscalationDecay overrides the default TTL.
	EscalationDecay time.Duration
	// Logger is optional; defaults to slog.Default().
	Logger *slog.Logger
	// Judge is the optional Tier-2 LLM judge (Slice 7). When nil, the
	// detector collapses scoring.VerdictUncertain to "block" with
	// ReasonDetectionBlocked, preserving Slice-3 behavior. When set, the
	// detector calls Evaluate exactly once per Uncertain verdict and
	// uses the returned verdict.
	Judge Judge
}

// Judge is the Tier-2 escalation contract (Slice 7). Nil-safe at the
// call site.
type Judge interface {
	Evaluate(ctx context.Context, normalized string) JudgeDecision
}

// JudgeDecision is the judge's response, mapped from its internal
// (block|allow|unknown) verdict.
type JudgeDecision struct {
	Verdict string // "block" | "allow" | "unknown"
}

// Detector orchestrates Slice-3 Tier-1 detection (and, when configured,
// Tier-2 LLM judge escalation per Slice 7).
type Detector struct {
	engine  rules.Engine
	cache   *cache.LRU
	session *SessionTracker
	judge   Judge
	logger  *slog.Logger
	closed  atomic.Bool
}

// New wires a Detector from the given config.
func New(cfg DetectorConfig) (*Detector, error) {
	rs := cfg.RuleSet
	if rs == nil {
		rs = builtin.MustLoad()
	}
	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	capacity := cfg.CacheCapacity
	if capacity <= 0 {
		capacity = 16384
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	d := &Detector{
		engine: rules.NewEngine(rs),
		cache:  cache.NewLRU(capacity, ttl),
		judge:  cfg.Judge,
		logger: logger,
	}
	if cfg.Store != nil {
		d.session = NewSessionTracker(cfg.Store, cfg.EscalationSalt, cfg.EscalationThreshold, cfg.EscalationDecay)
	}
	return d, nil
}

// Close marks the detector as closed. Further Detect calls return
// ErrDetectorClosed.
func (d *Detector) Close() error {
	d.closed.Store(true)
	return nil
}

// RulesVersion returns the loaded rule pack's version hash.
func (d *Detector) RulesVersion() string { return d.engine.Version() }

// ResetEscalation deletes the mutable escalation history for one tenant and
// subject. Detection caches are intentionally retained: they contain only
// rule-match results, not subject or session state.
func (d *Detector) ResetEscalation(ctx context.Context, tenant, sub string) error {
	if d.closed.Load() {
		return ErrDetectorClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if tenant == "" || sub == "" {
		return fmt.Errorf("%w: tenant and sub are required", ErrInvalidInput)
	}
	if d.session == nil {
		return nil
	}
	return d.session.Reset(ctx, tenant, sub)
}

// Detect runs the full Tier-1 pipeline: normalize → rule match → score,
// with cache lookup and session escalation bookkeeping.
func (d *Detector) Detect(ctx context.Context, in DetectInput) (*DetectResult, error) {
	if d.closed.Load() {
		return nil, ErrDetectorClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if in.Tenant == "" {
		return nil, fmt.Errorf("%w: tenant is required", ErrInvalidInput)
	}

	normText, trace, err := normalizer.Normalize(ctx, []byte(in.Text))
	if err != nil {
		switch {
		case errors.Is(err, normalizer.ErrInputTooLarge):
			return &DetectResult{
				Verdict:    "block",
				ReasonCode: string(policy.ReasonDetectionOversize),
				Trace:      trace,
			}, nil
		case errors.Is(err, normalizer.ErrInvalidUTF8):
			return &DetectResult{
				Verdict:    "block",
				ReasonCode: string(policy.ReasonDetectionInvalidUTF8),
				Trace:      trace,
			}, nil
		case errors.Is(err, normalizer.ErrDecodeBomb):
			return &DetectResult{
				Verdict:    "block",
				ReasonCode: string(policy.ReasonDetectionBlocked),
				Trace:      trace,
			}, nil
		}
		return nil, fmt.Errorf("detection: normalize: %w", err)
	}

	rulesVer := in.RulesVersion
	if rulesVer == "" {
		rulesVer = d.engine.Version()
	}
	key := cache.Key(in.Tenant, in.PolicyVersion, in.CatalogVersion, in.RoleID, rulesVer, normText)
	var matches []rules.Match
	var fromCache bool
	if cached, ok := d.cache.Get(key); ok {
		fromCache = true
		matches = make([]rules.Match, 0, len(cached.RuleIDs))
		for i, id := range cached.RuleIDs {
			var sev rules.Severity
			if i < len(cached.Severities) {
				sev = rules.Severity(cached.Severities[i])
			}
			var fc bool
			if i < len(cached.FailClosed) {
				fc = cached.FailClosed[i]
			}
			matches = append(matches, rules.Match{RuleID: id, Severity: sev, FailClosed: fc})
		}
	} else {
		matches = d.engine.Match(ctx, normText)
		// engine.Match returns []Match with no error, so a mid-scan cancellation
		// yields an empty slice indistinguishable from "no rules matched" — which
		// the scorer turns into a fail-open Allow. Re-check ctx and surface the
		// cancellation so the caller can fail closed instead.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sort.SliceStable(matches, func(i, j int) bool { return matches[i].RuleID < matches[j].RuleID })
	}

	// Record escalation for every match of severity ≥ Medium. We
	// accumulate the MAX observed severity so a single Detect call
	// contributes once (the scoring weight already reflects rarity).
	var escalated bool
	var maxSev rules.Severity
	for _, m := range matches {
		if m.Severity >= rules.SevMedium && m.Severity > maxSev {
			maxSev = m.Severity
		}
	}
	var escScore int64
	if d.session != nil && in.Sub != "" && maxSev > 0 {
		var err error
		escalated, escScore, err = d.session.Record(ctx, in.Tenant, in.Sub, maxSev)
		if err != nil {
			return nil, err
		}
	} else if d.session != nil && in.Sub != "" {
		var err error
		escScore, err = d.session.Get(ctx, in.Tenant, in.Sub)
		if err != nil {
			return nil, err
		}
		escalated = escScore >= d.session.Threshold()
	}

	threshold := int64(0)
	if d.session != nil {
		threshold = d.session.Threshold()
		if in.StrictMode && threshold > StrictEscalationThreshold {
			threshold = StrictEscalationThreshold
		}
	}
	sr := scoring.Score(scoring.ScoreInput{
		Matches:      matches,
		EscalationCt: escScore,
		EscalationTh: threshold,
		Trace:        trace,
		Strict:       in.StrictMode,
	})

	ruleIDs := make([]string, 0, len(matches))
	sevs := make([]uint8, 0, len(matches))
	fcs := make([]bool, 0, len(matches))
	for _, m := range matches {
		ruleIDs = append(ruleIDs, m.RuleID)
		sevs = append(sevs, uint8(m.Severity))
		fcs = append(fcs, m.FailClosed)
	}

	// Cache the raw scorer verdict (not the post-judge or escalation-
	// derived one, because both depend on state outside the cache key).
	// Cache write happens BEFORE the judge call so the judge's nonce
	// freshness guarantee holds across cache hits — every Uncertain
	// verdict re-runs the judge.
	if !fromCache {
		d.cache.Put(key, cache.Entry{
			Verdict:    uint8(sr.Verdict),
			ReasonCode: string(sr.Reason),
			RuleIDs:    append([]string(nil), ruleIDs...),
			Severities: append([]uint8(nil), sevs...),
			FailClosed: append([]bool(nil), fcs...),
		})
	}

	// Slice 7: route VerdictUncertain through the judge if one is wired,
	// otherwise collapse to Block (Slice-3 byte-compat path).
	verdictStr := "allow"
	switch sr.Verdict {
	case scoring.VerdictBlock:
		verdictStr = "block"
	case scoring.VerdictUncertain:
		if d.judge == nil {
			verdictStr = "block"
			sr.Reason = policy.ReasonDetectionBlocked
		} else if anyFailClosed(matches) {
			// FailClosed short-circuit: never consult the judge.
			verdictStr = "block"
			sr.Reason = policy.ReasonDetectionBlocked
		} else {
			dec := d.judge.Evaluate(ctx, string(normText))
			switch dec.Verdict {
			case "block":
				verdictStr = "block"
				sr.Reason = policy.ReasonJudgeBlocked
			case "allow":
				verdictStr = "allow"
				sr.Reason = policy.ReasonAllow
			default: // "unknown" — judge failed
				verdictStr = "block"
				sr.Reason = policy.ReasonJudgeUnavailable
			}
		}
	}

	// Escalation is checked AFTER cache to ensure sid rotation cannot
	// bypass — the cache key does not contain sessionID, and escalation
	// is enforced live from the session store.
	if escalated && verdictStr == "allow" {
		verdictStr = "block"
		sr.Reason = policy.ReasonDetectionSessionEscalation
	}

	d.logger.LogAttrs(ctx, slog.LevelDebug, "detection.detect",
		slog.String("tenant", in.Tenant),
		slog.String("verdict", verdictStr),
		slog.String("reason", string(sr.Reason)),
		slog.Int("matches", len(matches)),
		slog.Bool("escalated", escalated),
		slog.Any("trace", trace),
	)

	return &DetectResult{
		Verdict:          verdictStr,
		ReasonCode:       string(sr.Reason),
		MatchedRules:     ruleIDs,
		Flags:            traceFlagNames(trace),
		SessionEscalated: escalated,
		FromCache:        fromCache,
		Trace:            trace,
	}, nil
}

// anyFailClosed reports whether any match was tagged FailClosed at
// rule-load time (Slice 7). Used by the detector to short-circuit the
// judge call on un-bypassable rule hits.
func anyFailClosed(matches []rules.Match) bool {
	for _, m := range matches {
		if m.FailClosed {
			return true
		}
	}
	return false
}

// traceFlagNames returns a stable sorted list of flag names set in
// the trace. Used for logging and DetectResult.Flags.
func traceFlagNames(tr normalizer.Trace) []string {
	var out []string
	if tr.Flags&normalizer.FlagInvisibles != 0 {
		out = append(out, "invisibles")
	}
	if tr.Flags&normalizer.FlagHomoglyph != 0 {
		out = append(out, "homoglyph")
	}
	if tr.Flags&normalizer.FlagEncodingDecoded != 0 {
		out = append(out, "encoding_decoded")
	}
	if tr.Flags&normalizer.FlagLeetspeak != 0 {
		out = append(out, "leetspeak")
	}
	if tr.Flags&normalizer.FlagSeparated != 0 {
		out = append(out, "separated")
	}
	if tr.Flags&normalizer.FlagRepeated != 0 {
		out = append(out, "repeated")
	}
	if tr.Flags&normalizer.FlagMarkup != 0 {
		out = append(out, "markup")
	}
	if tr.Flags&normalizer.FlagLowercase != 0 {
		out = append(out, "lowercase")
	}
	return out
}
