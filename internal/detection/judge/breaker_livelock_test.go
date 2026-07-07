package judge

import (
	"testing"
	"time"
)

// TestCircuit_CooldownNotReArmedByOngoingFailures is the regression for the
// breaker livelock: while already open, further reportFailure(false) calls
// (e.g. sustained local rate-limit sheds) must NOT push openedAt forward, or the
// cooldown never elapses and the breaker never half-opens to probe a recovered
// upstream.
func TestCircuit_CooldownNotReArmedByOngoingFailures(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	clock, nanos := newClock(start)
	b := newBreaker(2, 30*time.Second, 10*time.Second, clock) // threshold=2, window=30s, cooldown=10s

	// Trip the breaker open at t0.
	for i := 0; i < 2; i++ {
		b.allow()
		b.reportFailure(false)
	}
	if b.stateForTest() != breakerOpen {
		t.Fatal("expected open after threshold failures")
	}

	// Keep failing while open, advancing the clock — the classic sustained-load
	// pattern. Before the fix these re-armed openedAt on every call.
	nanos.Add(int64(5 * time.Second))
	b.reportFailure(false)
	nanos.Add(int64(6 * time.Second)) // now t0+11s, past the 10s cooldown measured from t0

	// The breaker must admit a probe now (cooldown elapsed relative to the
	// ORIGINAL open, not the last failure).
	admit, isProbe := b.allow()
	if !admit || !isProbe {
		t.Fatalf("expected a probe admit once cooldown elapsed from the original open; got admit=%v probe=%v (openedAt was re-armed = livelock)", admit, isProbe)
	}
}
