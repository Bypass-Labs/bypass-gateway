package judge

import (
	"sync"
	"sync/atomic"
	"time"
)

// breakerState is the circuit breaker's tri-state.
type breakerState int32

const (
	breakerClosed breakerState = iota
	breakerOpen
	breakerHalfOpen
)

// breaker is a per-Judge in-process circuit breaker.
//
// State machine:
//
//	closed -- N failures within window --> open
//	open   -- cooldown elapsed         --> half_open (one probe admitted)
//	half_open -- probe success         --> closed
//	half_open -- probe failure         --> open (cooldown re-armed)
//
// Failures counted: network error, 5xx, 429, context deadline, schema
// violation, any 4xx other than 429. The detector code that owns this
// breaker reports outcomes via reportSuccess / reportFailure.
type breaker struct {
	threshold int
	window    time.Duration
	cooldown  time.Duration
	clock     func() time.Time

	mu            sync.Mutex
	state         breakerState
	failures      []time.Time
	openedAt      time.Time
	stickyUntil   time.Time // budget exhaustion forces open until this time
	probeInFlight int32
}

func newBreaker(threshold int, window, cooldown time.Duration, clock func() time.Time) *breaker {
	if threshold <= 0 {
		threshold = 5
	}
	if window <= 0 {
		window = 30 * time.Second
	}
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	if clock == nil {
		clock = time.Now
	}
	return &breaker{
		threshold: threshold,
		window:    window,
		cooldown:  cooldown,
		clock:     clock,
		state:     breakerClosed,
	}
}

// allow returns (true, false) if the call should be admitted as a
// normal request, (true, true) if admitted as a half-open probe (in
// which case the caller MUST call reportSuccess or reportFailure
// exactly once), or (false, false) if the call is denied because the
// breaker is open.
func (b *breaker) allow() (admit bool, isProbe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	// Sticky-open path (budget exhaustion): nothing admitted, ever,
	// until stickyUntil elapses.
	if !b.stickyUntil.IsZero() && now.Before(b.stickyUntil) {
		return false, false
	}
	if !b.stickyUntil.IsZero() && !now.Before(b.stickyUntil) {
		// Sticky window expired: clear and fall through.
		b.stickyUntil = time.Time{}
		b.state = breakerClosed
		b.failures = nil
	}
	switch b.state {
	case breakerClosed:
		return true, false
	case breakerOpen:
		if now.Sub(b.openedAt) < b.cooldown {
			return false, false
		}
		// Cooldown elapsed: try half-open. CAS guarantees exactly one
		// probe at a time.
		if !atomic.CompareAndSwapInt32(&b.probeInFlight, 0, 1) {
			return false, false
		}
		b.state = breakerHalfOpen
		return true, true
	case breakerHalfOpen:
		// Already a probe in flight.
		return false, false
	}
	return false, false
}

// reportSuccess records a successful call. If we were probing, the
// breaker closes and the failure window clears.
func (b *breaker) reportSuccess(isProbe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if isProbe {
		atomic.StoreInt32(&b.probeInFlight, 0)
		b.state = breakerClosed
		b.failures = nil
		b.openedAt = time.Time{}
		return
	}
	// Non-probe success on closed: nothing to do.
}

// reportFailure records a failed call. If we were probing, the breaker
// re-opens and cooldown is re-armed. Otherwise the failure is added to
// the rolling window and the threshold is checked.
func (b *breaker) reportFailure(isProbe bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	if isProbe {
		atomic.StoreInt32(&b.probeInFlight, 0)
		b.state = breakerOpen
		b.openedAt = now
		return
	}
	// Trim expired failures.
	cutoff := now.Add(-b.window)
	kept := b.failures[:0]
	for _, t := range b.failures {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	b.failures = append(kept, now)
	if len(b.failures) >= b.threshold {
		// Only stamp openedAt when transitioning INTO open. Re-arming it on
		// every failure while already open (e.g. sustained local rate-limit
		// sheds, which call reportFailure before allow()) pushes the cooldown
		// deadline forward forever, so the breaker never reaches half-open to
		// probe a recovered upstream — a livelock.
		if b.state != breakerOpen {
			b.state = breakerOpen
			b.openedAt = now
		}
	}
}

// tripUntil forces the breaker into a sticky-open state until the
// given absolute time. Used by the daily budget cap so the breaker
// stays open for the rest of the UTC day.
func (b *breaker) tripUntil(t time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.state = breakerOpen
	b.openedAt = b.clock()
	b.stickyUntil = t
}

// stateForTest returns the current state for tests. Not used in
// production code paths.
func (b *breaker) stateForTest() breakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}
