package cache_test

import (
	"testing"
	"time"

	"github.com/aifw/aifw/internal/detection/cache"
)

func TestCache_KeyCrossTenantIsolation(t *testing.T) {
	a := cache.Key("tenant-a", "pv", "cv", "role", "rv", []byte("hello world"))
	b := cache.Key("tenant-b", "pv", "cv", "role", "rv", []byte("hello world"))
	if a == b {
		t.Fatal("cross-tenant key collision")
	}
}

func TestCache_KeyIncludesAllVersions(t *testing.T) {
	base := cache.Key("t", "pv1", "cv1", "r1", "rv1", []byte("x"))
	cases := map[string][32]byte{
		"policyVersion":  cache.Key("t", "pv2", "cv1", "r1", "rv1", []byte("x")),
		"catalogVersion": cache.Key("t", "pv1", "cv2", "r1", "rv1", []byte("x")),
		"roleID":         cache.Key("t", "pv1", "cv1", "r2", "rv1", []byte("x")),
		"rulesVersion":   cache.Key("t", "pv1", "cv1", "r1", "rv2", []byte("x")),
		"normalized":     cache.Key("t", "pv1", "cv1", "r1", "rv1", []byte("y")),
	}
	for name, k := range cases {
		if k == base {
			t.Errorf("%s change did not alter key", name)
		}
	}
	// Length-prefix collision test: ("ab","c") vs ("a","bc").
	k1 := cache.Key("ab", "c", "", "", "", nil)
	k2 := cache.Key("a", "bc", "", "", "", nil)
	if k1 == k2 {
		t.Fatal("length prefix failed to prevent boundary collision")
	}
}

func TestCache_HitReturnsSameVerdict(t *testing.T) {
	c := cache.NewLRU(8, time.Minute)
	k := cache.Key("t", "pv", "cv", "r", "rv", []byte("hello"))
	c.Put(k, cache.Entry{Verdict: 2, ReasonCode: "detection_blocked", RuleIDs: []string{"R-EN-PI-001"}})
	got, ok := c.Get(k)
	if !ok {
		t.Fatal("expected hit")
	}
	if got.Verdict != 2 || got.ReasonCode != "detection_blocked" {
		t.Fatalf("got %+v", got)
	}
	if len(got.RuleIDs) != 1 || got.RuleIDs[0] != "R-EN-PI-001" {
		t.Fatalf("rule ids=%v", got.RuleIDs)
	}
}

func TestCache_LRUEviction(t *testing.T) {
	c := cache.NewLRU(2, time.Minute)
	k1 := cache.Key("t", "", "", "", "", []byte("one"))
	k2 := cache.Key("t", "", "", "", "", []byte("two"))
	k3 := cache.Key("t", "", "", "", "", []byte("three"))
	c.Put(k1, cache.Entry{Verdict: 1})
	c.Put(k2, cache.Entry{Verdict: 1})
	c.Put(k3, cache.Entry{Verdict: 1})
	if _, ok := c.Get(k1); ok {
		t.Fatal("k1 should have been evicted")
	}
	if _, ok := c.Get(k2); !ok {
		t.Fatal("k2 missing")
	}
	if _, ok := c.Get(k3); !ok {
		t.Fatal("k3 missing")
	}
}

func TestCache_TTLEviction(t *testing.T) {
	c := cache.NewLRU(8, time.Minute)
	now := time.Unix(1000, 0)
	c.SetNowForTest(func() time.Time { return now })
	k := cache.Key("t", "", "", "", "", []byte("x"))
	c.Put(k, cache.Entry{Verdict: 1})
	if _, ok := c.Get(k); !ok {
		t.Fatal("fresh entry missing")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := c.Get(k); ok {
		t.Fatal("stale entry should be evicted by TTL")
	}
}
