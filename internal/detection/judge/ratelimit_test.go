package judge

import (
	"testing"
	"time"
)

func TestRateLimit_MaxRPS(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clock, nanos := newClock(start)
	rl := newRateLimiter(5, 1_000_000, 0, 0, clock)
	for i := 0; i < 5; i++ {
		if d := rl.allow(); d != limitOK {
			t.Fatalf("iter %d limited unexpectedly: %v", i, d)
		}
	}
	if d := rl.allow(); d != limitRPSExceeded {
		t.Fatalf("expected rps exceeded, got %v", d)
	}
	// Advance 1 second, full bucket refill.
	nanos.Add(int64(time.Second))
	if d := rl.allow(); d != limitOK {
		t.Fatalf("after refill expected OK, got %v", d)
	}
}

func TestRateLimit_DailyRequestsExhaustion(t *testing.T) {
	start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clock, nanos := newClock(start)
	rl := newRateLimiter(1000, 3, 0, 0, clock)
	for i := 0; i < 3; i++ {
		if d := rl.allow(); d != limitOK {
			t.Fatalf("iter %d %v", i, d)
		}
	}
	if d := rl.allow(); d != limitDailyRequestsExceeded {
		t.Fatalf("expected daily reqs exceeded, got %v", d)
	}
	// Roll past UTC midnight — daily counter resets.
	nanos.Store(start.Add(13 * time.Hour).UnixNano())
	if d := rl.allow(); d != limitOK {
		t.Fatalf("after midnight expected OK, got %v", d)
	}
}

func TestRateLimit_DailySpendCapEnforced(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock, _ := newClock(start)
	// Spend cap = $0.10, cost per call = $0.04 — only 2 calls allowed
	// before the next call would exceed the cap.
	rl := newRateLimiter(100, 1_000_000, 0.10, 0.04, clock)
	if d := rl.allow(); d != limitOK {
		t.Fatalf("call 1: %v", d)
	}
	if d := rl.allow(); d != limitOK {
		t.Fatalf("call 2: %v", d)
	}
	if d := rl.allow(); d != limitDailySpendExceeded {
		t.Fatalf("call 3 should hit spend cap, got %v", d)
	}
}

func TestRateLimit_NextDayStart(t *testing.T) {
	start := time.Date(2026, 6, 15, 14, 30, 0, 0, time.UTC)
	clock, _ := newClock(start)
	rl := newRateLimiter(1, 1, 0, 0, clock)
	want := time.Date(2026, 6, 16, 0, 0, 0, 0, time.UTC)
	if got := rl.nextDayStart(); !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
