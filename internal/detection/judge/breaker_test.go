package judge

import (
	"sync/atomic"
	"testing"
	"time"
)

func newClock(start time.Time) (func() time.Time, *atomic.Int64) {
	var nanos atomic.Int64
	nanos.Store(start.UnixNano())
	clock := func() time.Time { return time.Unix(0, nanos.Load()) }
	return clock, &nanos
}

func TestCircuit_ClosedOnSuccess(t *testing.T) {
	b := newBreaker(5, 30*time.Second, 60*time.Second, time.Now)
	for i := 0; i < 10; i++ {
		admit, isProbe := b.allow()
		if !admit || isProbe {
			t.Fatalf("iter %d admit=%v probe=%v", i, admit, isProbe)
		}
		b.reportSuccess(false)
	}
	if b.stateForTest() != breakerClosed {
		t.Fatal("expected closed")
	}
}

func TestCircuit_OpensAfterThresholdFailures(t *testing.T) {
	b := newBreaker(5, 30*time.Second, 60*time.Second, time.Now)
	for i := 0; i < 5; i++ {
		admit, isProbe := b.allow()
		if !admit || isProbe {
			t.Fatalf("iter %d should admit, got admit=%v probe=%v", i, admit, isProbe)
		}
		b.reportFailure(false)
	}
	if b.stateForTest() != breakerOpen {
		t.Fatal("expected open after threshold failures")
	}
	admit, _ := b.allow()
	if admit {
		t.Fatal("breaker should deny calls while open")
	}
}

func TestCircuit_HalfOpenAfterCooldown_SingleProbe(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	clock, nanos := newClock(start)
	b := newBreaker(3, 30*time.Second, 60*time.Second, clock)
	// Trip the breaker.
	for i := 0; i < 3; i++ {
		admit, _ := b.allow()
		if !admit {
			t.Fatal("should admit")
		}
		b.reportFailure(false)
	}
	if b.stateForTest() != breakerOpen {
		t.Fatal("expected open")
	}
	// Within cooldown — denied.
	nanos.Add(int64(30 * time.Second))
	admit, _ := b.allow()
	if admit {
		t.Fatal("still in cooldown — should deny")
	}
	// Past cooldown — exactly one probe admitted.
	nanos.Add(int64(31 * time.Second))
	admit1, isProbe1 := b.allow()
	if !admit1 || !isProbe1 {
		t.Fatalf("expected probe admit, got admit=%v probe=%v", admit1, isProbe1)
	}
	admit2, _ := b.allow()
	if admit2 {
		t.Fatal("second concurrent caller must NOT get the probe slot")
	}
	// Probe success closes the breaker.
	b.reportSuccess(true)
	if b.stateForTest() != breakerClosed {
		t.Fatal("probe success should close breaker")
	}
	// Now normal calls admitted.
	admit3, _ := b.allow()
	if !admit3 {
		t.Fatal("expected admit after probe success")
	}
}

func TestCircuit_FullyOpenDuringCooldown_CallsSkipped(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	clock, nanos := newClock(start)
	b := newBreaker(2, 10*time.Second, 30*time.Second, clock)
	for i := 0; i < 2; i++ {
		_, _ = b.allow()
		b.reportFailure(false)
	}
	for i := 0; i < 5; i++ {
		nanos.Add(int64(2 * time.Second))
		admit, _ := b.allow()
		if admit {
			t.Fatalf("iter %d unexpectedly admitted in cooldown", i)
		}
	}
}

func TestCircuit_ProbeFailureReopens(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	clock, nanos := newClock(start)
	b := newBreaker(2, 10*time.Second, 5*time.Second, clock)
	for i := 0; i < 2; i++ {
		_, _ = b.allow()
		b.reportFailure(false)
	}
	nanos.Add(int64(6 * time.Second))
	admit, isProbe := b.allow()
	if !admit || !isProbe {
		t.Fatal("expected probe")
	}
	b.reportFailure(true)
	if b.stateForTest() != breakerOpen {
		t.Fatal("probe failure must reopen")
	}
	admit2, _ := b.allow()
	if admit2 {
		t.Fatal("should be in cooldown again")
	}
}

func TestCircuit_TripUntilStickyOpen(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	clock, nanos := newClock(start)
	b := newBreaker(5, 30*time.Second, 60*time.Second, clock)
	until := start.Add(2 * time.Hour)
	b.tripUntil(until)
	for i := 0; i < 10; i++ {
		nanos.Add(int64(10 * time.Minute))
		admit, _ := b.allow()
		if admit {
			t.Fatalf("iter %d unexpectedly admitted (sticky-open until %v)", i, until)
		}
	}
	// Past sticky window, normal calls resume.
	nanos.Store(until.Add(time.Second).UnixNano())
	admit, _ := b.allow()
	if !admit {
		t.Fatal("expected admit after sticky window expired")
	}
}
