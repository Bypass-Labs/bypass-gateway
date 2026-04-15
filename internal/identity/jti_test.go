package identity

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/sharedstore"
)

func newMemoryJTI(t *testing.T) (*JTICache, *sharedstore.MemoryStore) {
	t.Helper()
	s := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	t.Cleanup(func() { _ = s.Close() })
	return NewJTICache(s), s
}

func TestJTI_ReplayRejected(t *testing.T) {
	ctx := context.Background()
	c, _ := newMemoryJTI(t)
	if err := c.CheckAndRecord(ctx, "acme", "jti1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := c.CheckAndRecord(ctx, "acme", "jti1", time.Minute); !errors.Is(err, ErrReplayDetected) {
		t.Errorf("want ErrReplayDetected, got %v", err)
	}
}

func TestJTI_MultiInstanceSharedStore(t *testing.T) {
	ctx := context.Background()
	s := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer s.Close()
	c1 := NewJTICache(s)
	c2 := NewJTICache(s)
	if err := c1.CheckAndRecord(ctx, "acme", "j1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := c2.CheckAndRecord(ctx, "acme", "j1", time.Minute); !errors.Is(err, ErrReplayDetected) {
		t.Errorf("want ErrReplayDetected, got %v", err)
	}
}

// spyStore wraps a sharedstore.Store to capture TTLs passed to SetNX.
type spyStore struct {
	inner   sharedstore.Store
	lastTTL atomic.Int64
}

func (s *spyStore) Incr(ctx context.Context, k string) (int64, error) {
	return s.inner.Incr(ctx, k)
}
func (s *spyStore) IncrBy(ctx context.Context, k string, n int64) (int64, error) {
	return s.inner.IncrBy(ctx, k, n)
}
func (s *spyStore) GetCounter(ctx context.Context, k string) (int64, error) {
	return s.inner.GetCounter(ctx, k)
}
func (s *spyStore) Expire(ctx context.Context, k string, ttl time.Duration) error {
	return s.inner.Expire(ctx, k, ttl)
}
func (s *spyStore) SlidingWindowIncr(ctx context.Context, k string, w time.Duration) (int64, error) {
	return s.inner.SlidingWindowIncr(ctx, k, w)
}
func (s *spyStore) SetNX(ctx context.Context, k string, v []byte, ttl time.Duration) (bool, error) {
	s.lastTTL.Store(ttl.Nanoseconds())
	return s.inner.SetNX(ctx, k, v, ttl)
}
func (s *spyStore) SAdd(ctx context.Context, k, m string, ttl time.Duration) (bool, error) {
	return s.inner.SAdd(ctx, k, m, ttl)
}
func (s *spyStore) SRem(ctx context.Context, k, m string) error { return s.inner.SRem(ctx, k, m) }
func (s *spyStore) SIsMember(ctx context.Context, k, m string) (bool, error) {
	return s.inner.SIsMember(ctx, k, m)
}
func (s *spyStore) Get(ctx context.Context, k string) ([]byte, error) { return s.inner.Get(ctx, k) }
func (s *spyStore) Set(ctx context.Context, k string, v []byte, ttl time.Duration) error {
	return s.inner.Set(ctx, k, v, ttl)
}
func (s *spyStore) Del(ctx context.Context, k string) error { return s.inner.Del(ctx, k) }
func (s *spyStore) Publish(ctx context.Context, c string, p []byte) error {
	return s.inner.Publish(ctx, c, p)
}
func (s *spyStore) Subscribe(ctx context.Context, c string) (sharedstore.Subscription, error) {
	return s.inner.Subscribe(ctx, c)
}
func (s *spyStore) Close() error { return s.inner.Close() }

func TestJTI_TTLEqualsExpMinusNowPlusSkew(t *testing.T) {
	// Exercised via resolver path: mint a token with exp=now+600, skew=30s
	// → jti TTL should be 600+30+5 = 635s.
	f := newFixture(t, true)
	// Swap in spy store.
	inner := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{Now: f.now})
	defer inner.Close()
	spy := &spyStore{inner: inner}
	f.resolver.jti = NewJTICache(spy)
	c := f.baseClaims()
	c["jti"] = "xyz"
	if _, err := f.resolve(t, c); err != nil {
		t.Fatal(err)
	}
	want := int64((600 + 30 + 5) * time.Second)
	if got := spy.lastTTL.Load(); got != want {
		t.Errorf("want ttl %d, got %d", want, got)
	}
}

func TestJTI_ParallelReplayOneWinner(t *testing.T) {
	ctx := context.Background()
	c, _ := newMemoryJTI(t)
	const N = 1000
	var wg sync.WaitGroup
	var winners atomic.Int64
	wg.Add(N)
	start := make(chan struct{})
	for i := 0; i < N; i++ {
		go func() {
			defer wg.Done()
			<-start
			if err := c.CheckAndRecord(ctx, "acme", "jx", time.Minute); err == nil {
				winners.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Errorf("want exactly 1 winner, got %d", winners.Load())
	}
}

func TestJTI_RejectsMissingJTIWhenRequireJTI(t *testing.T) {
	f := newFixture(t, true)
	c := f.baseClaims()
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrMissingClaim) {
		t.Errorf("want ErrMissingClaim, got %v", err)
	}
}

func TestJTI_ReplayAfterExpiryAccepted(t *testing.T) {
	// When the token has expired, the resolver returns ErrTokenExpired
	// regardless of jti state. Assert composition: the TTL expiry of the
	// jti record does not cause an old token to suddenly become valid.
	f := newFixture(t, true)
	c := f.baseClaims()
	c["jti"] = "old"
	c["exp"] = f.now().Unix() - 120
	c["iat"] = f.now().Unix() - 3600
	c["nbf"] = f.now().Unix() - 3600
	_, err := f.resolve(t, c)
	if !errors.Is(err, ErrTokenExpired) {
		t.Errorf("want ErrTokenExpired, got %v", err)
	}
}
