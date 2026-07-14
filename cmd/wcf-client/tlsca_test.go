package main

import (
	"crypto/tls"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testCAClock struct {
	nanos atomic.Int64
}

func newTestCAClock(now time.Time) *testCAClock {
	clock := &testCAClock{}
	clock.Set(now)
	return clock
}

func (c *testCAClock) Now() time.Time {
	return time.Unix(0, c.nanos.Load()).UTC()
}

func (c *testCAClock) Set(now time.Time) {
	c.nanos.Store(now.UnixNano())
}

func newTestCA(t *testing.T, clock *testCAClock) *WFCA {
	t.Helper()
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca.now = clock.Now
	return ca
}

func requireLeaf(t *testing.T, cert *tls.Certificate) {
	t.Helper()
	if cert == nil || cert.Leaf == nil {
		t.Fatal("leaf certificate was not parsed")
	}
}

func TestLeafCertCacheRenewsBeforeExpiry(t *testing.T) {
	clock := newTestCAClock(time.Now().UTC().Truncate(time.Second))
	ca := newTestCA(t, clock)

	first, err := ca.LeafCert("claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	requireLeaf(t, first)

	clock.Set(first.Leaf.NotAfter.Add(-leafCertificateRenewBefore - time.Nanosecond))
	reused, err := ca.LeafCert("claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	if reused != first {
		t.Fatal("leaf rotated before entering the renewal window")
	}

	clock.Set(first.Leaf.NotAfter.Add(-leafCertificateRenewBefore))
	renewed, err := ca.LeafCert("claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	requireLeaf(t, renewed)
	if renewed == first {
		t.Fatal("leaf was reused at the renewal threshold")
	}
	if !reusableLeafCertificate(renewed, clock.Now()) {
		t.Fatal("renewed leaf is not usable for the full renewal window")
	}
}

func TestLeafCertConcurrentRenewalConverges(t *testing.T) {
	clock := newTestCAClock(time.Now().UTC().Truncate(time.Second))
	ca := newTestCA(t, clock)

	stale, err := ca.LeafCert("api.anthropic.com")
	if err != nil {
		t.Fatal(err)
	}
	requireLeaf(t, stale)
	clock.Set(stale.Leaf.NotAfter.Add(-leafCertificateRenewBefore))

	const callers = 24
	start := make(chan struct{})
	results := make([]*tls.Certificate, callers)
	errs := make([]error, callers)
	var wait sync.WaitGroup
	wait.Add(callers)
	for i := range results {
		go func(index int) {
			defer wait.Done()
			<-start
			results[index], errs[index] = ca.LeafCert("api.anthropic.com")
		}(i)
	}
	close(start)
	wait.Wait()

	for i := range results {
		if errs[i] != nil {
			t.Fatalf("caller %d: %v", i, errs[i])
		}
		if results[i] == stale {
			t.Fatalf("caller %d received the stale leaf", i)
		}
		if results[i] != results[0] {
			t.Fatalf("caller %d received a different renewed leaf", i)
		}
	}
	if !reusableLeafCertificate(results[0], clock.Now()) {
		t.Fatal("concurrent renewal did not return a usable leaf")
	}
}
