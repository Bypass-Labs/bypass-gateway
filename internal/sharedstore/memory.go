package sharedstore

import (
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// MemoryOptions configures MemoryStore construction.
type MemoryOptions struct {
	Shards        int              // default 16, must be a power of 2
	JanitorPeriod time.Duration    // default 1s
	Now           func() time.Time // injectable clock
	Logger        *slog.Logger
	SubBufSize    int // default 64
}

// memKind distinguishes how an entry is used, so e.g. a Get on a Set key
// returns ErrNotFound instead of a type panic.
type memKind uint8

const (
	kindKV memKind = iota + 1
	kindCounter
	kindSet
)

type memEntry struct {
	kind     memKind
	bytes    []byte
	members  map[string]time.Time // per-member TTL for Set
	counter  int64
	expireAt time.Time // zero = no TTL; for Set entries this is max of member expiries
}

type shard struct {
	mu sync.Mutex
	m  map[string]*memEntry
}

// MemoryStore is the in-memory Store implementation. Operations are
// sharded across 16 locks (configurable power-of-two) indexed by FNV-1a
// hash of the key masked to the shard count.
type MemoryStore struct {
	shards    []*shard
	mask      uint64
	now       func() time.Time
	logger    *slog.Logger
	subBuf    int
	janitorP  time.Duration
	closeOnce sync.Once
	closed    atomic.Bool
	stop      chan struct{}
	done      chan struct{}

	// pub/sub
	psMu   sync.Mutex
	psSubs map[string]map[*memSub]struct{}
	psOpen bool
}

// NewMemoryStore constructs a MemoryStore. nil options yields all defaults.
func NewMemoryStore(opts MemoryOptions) *MemoryStore {
	if opts.Shards <= 0 {
		opts.Shards = 16
	}
	// Round up to power of two.
	n := 1
	for n < opts.Shards {
		n <<= 1
	}
	if opts.JanitorPeriod <= 0 {
		opts.JanitorPeriod = time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.SubBufSize <= 0 {
		opts.SubBufSize = 64
	}
	s := &MemoryStore{
		shards:   make([]*shard, n),
		mask:     uint64(n - 1),
		now:      opts.Now,
		logger:   opts.Logger,
		subBuf:   opts.SubBufSize,
		janitorP: opts.JanitorPeriod,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		psSubs:   make(map[string]map[*memSub]struct{}),
		psOpen:   true,
	}
	for i := range s.shards {
		s.shards[i] = &shard{m: make(map[string]*memEntry)}
	}
	go s.janitor()
	return s
}

func (s *MemoryStore) shardFor(key string) *shard {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return s.shards[h.Sum64()&s.mask]
}

// expired returns true if e has an expireAt in the past.
func (s *MemoryStore) expired(e *memEntry) bool {
	if e == nil {
		return true
	}
	if e.expireAt.IsZero() {
		return false
	}
	return !s.now().Before(e.expireAt)
}

func (s *MemoryStore) checkClosed() error {
	if s.closed.Load() {
		return ErrClosed
	}
	return nil
}

// --- Counter ---

func (s *MemoryStore) Incr(ctx context.Context, key string) (int64, error) {
	return s.IncrBy(ctx, key, 1)
}

func (s *MemoryStore) IncrBy(ctx context.Context, key string, n int64) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.checkClosed(); err != nil {
		return 0, err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if !ok || s.expired(e) || e.kind != kindCounter {
		e = &memEntry{kind: kindCounter}
		sh.m[key] = e
	}
	e.counter += n
	return e.counter, nil
}

func (s *MemoryStore) GetCounter(ctx context.Context, key string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.checkClosed(); err != nil {
		return 0, err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if !ok || s.expired(e) || e.kind != kindCounter {
		return 0, nil
	}
	return e.counter, nil
}

func (s *MemoryStore) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkClosed(); err != nil {
		return err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if !ok || s.expired(e) {
		return ErrNotFound
	}
	e.expireAt = s.now().Add(ttl)
	return nil
}

// SlidingWindowIncr is a coarse in-memory sliding-window counter.
// Key layout: we store per-key (count, windowStart). On each call, if the
// window has rolled, we reset. This is correct for slice 1 (no Redis).
func (s *MemoryStore) SlidingWindowIncr(ctx context.Context, key string, window time.Duration) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.checkClosed(); err != nil {
		return 0, err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	now := s.now()
	if !ok || e.kind != kindCounter || e.expireAt.IsZero() || !now.Before(e.expireAt) {
		e = &memEntry{kind: kindCounter, counter: 0, expireAt: now.Add(window)}
		sh.m[key] = e
	}
	e.counter++
	return e.counter, nil
}

// --- SetNX ---

func (s *MemoryStore) SetNX(ctx context.Context, key string, value []byte, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.checkClosed(); err != nil {
		return false, err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if ok && !s.expired(e) {
		return false, nil
	}
	ne := &memEntry{kind: kindKV, bytes: append([]byte(nil), value...)}
	if ttl > 0 {
		ne.expireAt = s.now().Add(ttl)
	}
	sh.m[key] = ne
	return true, nil
}

// --- Set (of members) ---

func (s *MemoryStore) SAdd(ctx context.Context, key string, member string, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.checkClosed(); err != nil {
		return false, err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if !ok || s.expired(e) || e.kind != kindSet {
		e = &memEntry{kind: kindSet, members: make(map[string]time.Time)}
		sh.m[key] = e
	}
	var exp time.Time
	if ttl > 0 {
		exp = s.now().Add(ttl)
	}
	_, existed := e.members[member]
	e.members[member] = exp
	if !exp.IsZero() && exp.After(e.expireAt) {
		e.expireAt = exp
	}
	return !existed, nil
}

func (s *MemoryStore) SRem(ctx context.Context, key string, member string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkClosed(); err != nil {
		return err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if !ok || s.expired(e) || e.kind != kindSet {
		return nil
	}
	delete(e.members, member)
	return nil
}

func (s *MemoryStore) SIsMember(ctx context.Context, key string, member string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.checkClosed(); err != nil {
		return false, err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if !ok || s.expired(e) || e.kind != kindSet {
		return false, nil
	}
	exp, ok := e.members[member]
	if !ok {
		return false, nil
	}
	if !exp.IsZero() && !s.now().Before(exp) {
		delete(e.members, member)
		return false, nil
	}
	return true, nil
}

// --- KV ---

func (s *MemoryStore) Get(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.checkClosed(); err != nil {
		return nil, err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e, ok := sh.m[key]
	if !ok || s.expired(e) || e.kind != kindKV {
		return nil, ErrNotFound
	}
	out := make([]byte, len(e.bytes))
	copy(out, e.bytes)
	return out, nil
}

func (s *MemoryStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkClosed(); err != nil {
		return err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := &memEntry{kind: kindKV, bytes: append([]byte(nil), value...)}
	if ttl > 0 {
		e.expireAt = s.now().Add(ttl)
	}
	sh.m[key] = e
	return nil
}

func (s *MemoryStore) Del(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.checkClosed(); err != nil {
		return err
	}
	sh := s.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	delete(sh.m, key)
	return nil
}

// --- Janitor ---

func (s *MemoryStore) janitor() {
	defer close(s.done)
	t := time.NewTicker(s.janitorP)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.sweep()
		}
	}
}

func (s *MemoryStore) sweep() {
	for _, sh := range s.shards {
		sh.mu.Lock()
		for k, e := range sh.m {
			if s.expired(e) {
				delete(sh.m, k)
			}
		}
		sh.mu.Unlock()
	}
}

// Close stops the janitor, closes all subscriptions, and makes future
// operations return ErrClosed. Idempotent.
func (s *MemoryStore) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.stop)
		<-s.done

		// Close subscriber channels while holding psMu so they cannot race a
		// concurrent Publish send (which also runs under psMu) — otherwise the
		// send panics with "send on closed channel".
		s.psMu.Lock()
		s.psOpen = false
		subs := s.psSubs
		s.psSubs = make(map[string]map[*memSub]struct{})
		for _, chMap := range subs {
			for sub := range chMap {
				sub.closeOnce.Do(func() { close(sub.ch) })
			}
		}
		s.psMu.Unlock()
	})
	return closeErr
}

// compile-time assertion that MemoryStore satisfies Store.
var _ Store = (*MemoryStore)(nil)

// Helper used by tests to confirm entry counts across shards.
func (s *MemoryStore) debugSize() int {
	n := 0
	for _, sh := range s.shards {
		sh.mu.Lock()
		n += len(sh.m)
		sh.mu.Unlock()
	}
	return n
}

// fmt.Stringer-style format for debugging.
func (s *MemoryStore) String() string {
	return fmt.Sprintf("MemoryStore(shards=%d)", len(s.shards))
}
