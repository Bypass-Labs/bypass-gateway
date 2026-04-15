package cache

import (
	"container/list"
	"sync"
	"time"
)

// Entry is the cached value. Opaque to the cache.
type Entry struct {
	Verdict    uint8
	ReasonCode string
	RuleIDs    []string
	// Severities is parallel to RuleIDs; it lets the detector rebuild
	// the per-rule severity on a cache hit so session escalation can be
	// applied consistently between cached and fresh verdicts.
	Severities []uint8
	// FailClosed is parallel to RuleIDs (Slice 7). Lets the detector
	// rebuild the per-rule fail-closed bit on cache hit so the scorer's
	// hard-Block path is preserved across the cache boundary.
	FailClosed []bool
	Expires    time.Time
}

// LRU is a bounded, TTL-expiring LRU cache keyed by [32]byte (SHA-256).
type LRU struct {
	mu    sync.Mutex
	cap   int
	ttl   time.Duration
	ll    *list.List
	idx   map[[32]byte]*list.Element
	nowFn func() time.Time
}

type llEntry struct {
	key [32]byte
	val Entry
}

// NewLRU returns a cache with capacity cap and per-entry TTL ttl.
func NewLRU(cap int, ttl time.Duration) *LRU {
	if cap <= 0 {
		cap = 1024
	}
	return &LRU{
		cap:   cap,
		ttl:   ttl,
		ll:    list.New(),
		idx:   make(map[[32]byte]*list.Element, cap),
		nowFn: time.Now,
	}
}

// Get returns the cached entry if present and not expired.
func (c *LRU) Get(key [32]byte) (Entry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.idx[key]
	if !ok {
		return Entry{}, false
	}
	e := el.Value.(*llEntry)
	if c.nowFn().After(e.val.Expires) {
		c.ll.Remove(el)
		delete(c.idx, key)
		return Entry{}, false
	}
	c.ll.MoveToFront(el)
	return e.val, true
}

// Put stores an entry, refreshing TTL and evicting oldest on overflow.
func (c *LRU) Put(key [32]byte, v Entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v.Expires = c.nowFn().Add(c.ttl)
	if el, ok := c.idx[key]; ok {
		e := el.Value.(*llEntry)
		e.val = v
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&llEntry{key: key, val: v})
	c.idx[key] = el
	if c.ll.Len() > c.cap {
		old := c.ll.Back()
		if old != nil {
			oe := old.Value.(*llEntry)
			c.ll.Remove(old)
			delete(c.idx, oe.key)
		}
	}
}

// Len returns the current number of live entries (including any that
// are logically expired but not yet swept — same as list length).
func (c *LRU) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// SetNowForTest lets tests inject a clock.
func (c *LRU) SetNowForTest(fn func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nowFn = fn
}
