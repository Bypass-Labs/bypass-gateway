package judge

import (
	"sync"
	"time"
)

// rateLimiter is a per-replica token bucket plus a daily request and
// daily spend counter. All three limits share a single mutex; the
// hot-path cost is one mutex acquire and a clock read. Sufficient for
// the ≤50 RPS the judge is sized for.
//
// Not shared across replicas. A horizontally scaled deployment of N
// replicas can emit N×RPS to the upstream — Phase 3 moves this into
// sharedstore.
type rateLimiter struct {
	maxRPS        int
	maxDailyReqs  int64
	maxDailySpend int64 // micro-USD
	pricePerCall  int64 // micro-USD
	clock         func() time.Time

	mu         sync.Mutex
	tokens     float64
	lastRefill time.Time
	dayStart   time.Time
	reqsToday  int64
	spendToday int64
}

// limitDecision is what allow returns when it denies a call.
type limitDecision int

const (
	limitOK limitDecision = iota
	limitRPSExceeded
	limitDailyRequestsExceeded
	limitDailySpendExceeded
)

func newRateLimiter(maxRPS int, maxDailyReqs int64, maxDailySpendUSD, pricePerCallUSD float64, clock func() time.Time) *rateLimiter {
	if maxRPS <= 0 {
		maxRPS = 50
	}
	if maxDailyReqs <= 0 {
		maxDailyReqs = 100_000
	}
	if clock == nil {
		clock = time.Now
	}
	now := clock()
	return &rateLimiter{
		maxRPS:        maxRPS,
		maxDailyReqs:  maxDailyReqs,
		maxDailySpend: int64(maxDailySpendUSD * 1e6),
		pricePerCall:  int64(pricePerCallUSD * 1e6),
		clock:         clock,
		tokens:        float64(maxRPS),
		lastRefill:    now,
		dayStart:      midnightUTC(now),
	}
}

// allow consumes one token for the call if every limit permits it.
// Returns the precise reason the call was denied, if any.
func (r *rateLimiter) allow() limitDecision {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	// Daily counter rollover.
	if today := midnightUTC(now); today.After(r.dayStart) {
		r.dayStart = today
		r.reqsToday = 0
		r.spendToday = 0
	}
	// Daily caps come first — sticky in the sense that we never admit
	// past them; the breaker is then independently tripped by the
	// caller via tripUntil(midnightUTC + 24h).
	if r.reqsToday >= r.maxDailyReqs {
		return limitDailyRequestsExceeded
	}
	if r.maxDailySpend > 0 && r.spendToday+r.pricePerCall > r.maxDailySpend {
		return limitDailySpendExceeded
	}
	// Token bucket refill.
	elapsed := now.Sub(r.lastRefill).Seconds()
	if elapsed > 0 {
		r.tokens += elapsed * float64(r.maxRPS)
		if r.tokens > float64(r.maxRPS) {
			r.tokens = float64(r.maxRPS)
		}
		r.lastRefill = now
	}
	if r.tokens < 1.0 {
		return limitRPSExceeded
	}
	r.tokens -= 1.0
	r.reqsToday++
	r.spendToday += r.pricePerCall
	return limitOK
}

// nextDayStart returns the next UTC midnight after now, used by the
// breaker's sticky-open path on budget exhaustion.
func (r *rateLimiter) nextDayStart() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dayStart.Add(24 * time.Hour)
}

// midnightUTC truncates t to the start of its UTC day.
func midnightUTC(t time.Time) time.Time {
	utc := t.UTC()
	return time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
}
