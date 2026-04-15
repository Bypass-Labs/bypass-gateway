package sharedstore

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newStore(t *testing.T, now func() time.Time) *MemoryStore {
	t.Helper()
	s := NewMemoryStore(MemoryOptions{Now: now, JanitorPeriod: 10 * time.Millisecond})
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestMemory_SetNXAtomic(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Now)
	ok, err := s.SetNX(ctx, "k", []byte("v"), time.Minute)
	if err != nil || !ok {
		t.Fatalf("first setnx: ok=%v err=%v", ok, err)
	}
	ok, err = s.SetNX(ctx, "k", []byte("v2"), time.Minute)
	if err != nil || ok {
		t.Fatalf("second setnx must be false: ok=%v err=%v", ok, err)
	}
}

func TestMemory_ParallelSetNXExactlyOneWins(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Now)
	const N = 1000
	var winners atomic.Int64
	var wg sync.WaitGroup
	wg.Add(N)
	start := make(chan struct{})
	for i := 0; i < N; i++ {
		go func() {
			defer wg.Done()
			<-start
			ok, err := s.SetNX(ctx, "only", []byte("x"), time.Minute)
			if err != nil {
				t.Errorf("err: %v", err)
				return
			}
			if ok {
				winners.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Errorf("want 1 winner, got %d", winners.Load())
	}
}

func TestMemory_TTLExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	clock := &fakeClock{t: now}
	s := NewMemoryStore(MemoryOptions{Now: clock.Now, JanitorPeriod: time.Hour}) // disable janitor interference
	t.Cleanup(func() { _ = s.Close() })
	if ok, _ := s.SetNX(ctx, "k", []byte("v"), 10*time.Second); !ok {
		t.Fatal("setnx")
	}
	clock.Advance(9 * time.Second)
	if _, err := s.Get(ctx, "k"); err != nil {
		t.Errorf("still alive: %v", err)
	}
	clock.Advance(2 * time.Second)
	if _, err := s.Get(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestMemory_LazyExpiry(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	clock := &fakeClock{t: now}
	s := NewMemoryStore(MemoryOptions{Now: clock.Now, JanitorPeriod: time.Hour})
	t.Cleanup(func() { _ = s.Close() })
	_, _ = s.SetNX(ctx, "k", []byte("v"), time.Second)
	clock.Advance(2 * time.Second)
	// Lazy: subsequent SetNX should succeed (previous entry expired) without waiting for janitor.
	ok, _ := s.SetNX(ctx, "k", []byte("v2"), time.Second)
	if !ok {
		t.Error("expected lazy re-setnx to succeed")
	}
}

func TestMemory_JanitorEvicts(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	clock := &fakeClock{t: now}
	s := NewMemoryStore(MemoryOptions{Now: clock.Now, JanitorPeriod: 5 * time.Millisecond})
	t.Cleanup(func() { _ = s.Close() })
	_, _ = s.SetNX(ctx, "k", []byte("v"), time.Millisecond)
	clock.Advance(5 * time.Millisecond)
	// Wait for janitor to notice.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if s.debugSize() == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s.debugSize() != 0 {
		t.Errorf("janitor did not evict; size=%d", s.debugSize())
	}
}

func TestMemory_CloseIdempotent(t *testing.T) {
	s := NewMemoryStore(MemoryOptions{})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMemory_OpsAfterCloseReturnErrClosed(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore(MemoryOptions{})
	_ = s.Close()
	if _, err := s.SetNX(ctx, "k", nil, time.Second); !errors.Is(err, ErrClosed) {
		t.Errorf("setnx: %v", err)
	}
	if _, err := s.Get(ctx, "k"); !errors.Is(err, ErrClosed) {
		t.Errorf("get: %v", err)
	}
	if err := s.Set(ctx, "k", nil, 0); !errors.Is(err, ErrClosed) {
		t.Errorf("set: %v", err)
	}
	if _, err := s.Incr(ctx, "k"); !errors.Is(err, ErrClosed) {
		t.Errorf("incr: %v", err)
	}
	if err := s.Publish(ctx, "c", nil); !errors.Is(err, ErrClosed) {
		t.Errorf("publish: %v", err)
	}
	if _, err := s.Subscribe(ctx, "c"); !errors.Is(err, ErrClosed) {
		t.Errorf("subscribe: %v", err)
	}
}

func TestMemory_CounterAndExpire(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Now)
	n, _ := s.Incr(ctx, "c")
	if n != 1 {
		t.Errorf("want 1, got %d", n)
	}
	n, _ = s.IncrBy(ctx, "c", 4)
	if n != 5 {
		t.Errorf("want 5, got %d", n)
	}
	n, _ = s.GetCounter(ctx, "c")
	if n != 5 {
		t.Errorf("want 5, got %d", n)
	}
	if err := s.Expire(ctx, "c", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := s.Expire(ctx, "nope", time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("expire missing: want ErrNotFound, got %v", err)
	}
}

func TestMemory_KVRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Now)
	if err := s.Set(ctx, "k", []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, "k")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v" {
		t.Errorf("got %q", got)
	}
	_ = s.Del(ctx, "k")
	if _, err := s.Get(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestMemory_SetMembers(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Now)
	added, _ := s.SAdd(ctx, "s", "a", time.Minute)
	if !added {
		t.Error("first add")
	}
	added, _ = s.SAdd(ctx, "s", "a", time.Minute)
	if added {
		t.Error("dup")
	}
	ok, _ := s.SIsMember(ctx, "s", "a")
	if !ok {
		t.Error("member")
	}
	_ = s.SRem(ctx, "s", "a")
	ok, _ = s.SIsMember(ctx, "s", "a")
	if ok {
		t.Error("should be gone")
	}
}

func TestMemory_SlidingWindow(t *testing.T) {
	ctx := context.Background()
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	s := NewMemoryStore(MemoryOptions{Now: clock.Now, JanitorPeriod: time.Hour})
	t.Cleanup(func() { _ = s.Close() })
	n, _ := s.SlidingWindowIncr(ctx, "w", time.Second)
	if n != 1 {
		t.Errorf("want 1, got %d", n)
	}
	n, _ = s.SlidingWindowIncr(ctx, "w", time.Second)
	if n != 2 {
		t.Errorf("want 2, got %d", n)
	}
	clock.Advance(2 * time.Second)
	n, _ = s.SlidingWindowIncr(ctx, "w", time.Second)
	if n != 1 {
		t.Errorf("want 1 after rollover, got %d", n)
	}
}

func TestMemory_GetWrongKindReturnsNotFound(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, time.Now)
	_, _ = s.Incr(ctx, "c")
	if _, err := s.Get(ctx, "c"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

// fakeClock is a manually-advanced clock used by deterministic TTL tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}
