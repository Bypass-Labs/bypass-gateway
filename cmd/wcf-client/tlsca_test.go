package main

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoadExistingCAValidatesPairBeforeLeafMinting(t *testing.T) {
	root := t.TempDir()
	created, err := LoadOrCreateCA(root)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadOrCreateCA(root)
	if err != nil {
		t.Fatalf("reload valid CA pair: %v", err)
	}
	if caIdentityForCertificate(reloaded.caCert) != caIdentityForCertificate(created.caCert) {
		t.Fatal("reloaded CA identity changed")
	}
	leaf, err := reloaded.LeafCert("claude.ai")
	if err != nil {
		t.Fatalf("mint leaf from validated pair: %v", err)
	}
	if err := leaf.Leaf.CheckSignatureFrom(reloaded.caCert); err != nil {
		t.Fatalf("validated CA did not sign the leaf: %v", err)
	}
}

func TestLoadExistingCARejectsMismatchedOrAmbiguousPrivateKey(t *testing.T) {
	firstRoot := filepath.Join(t.TempDir(), "first")
	secondRoot := filepath.Join(t.TempDir(), "second")
	if _, err := LoadOrCreateCA(firstRoot); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(secondRoot); err != nil {
		t.Fatal(err)
	}
	secondKey, err := os.ReadFile(filepath.Join(secondRoot, "ca", "wfca.key"))
	if err != nil {
		t.Fatal(err)
	}
	firstKeyPath := filepath.Join(firstRoot, "ca", "wfca.key")
	if err := os.WriteFile(firstKeyPath, secondKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(firstRoot); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatched CA pair error = %v", err)
	}
	if err := os.WriteFile(firstKeyPath, append(secondKey, secondKey...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(firstRoot); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("ambiguous CA key error = %v", err)
	}
}

func TestInitializeTLSCARepairsOnlyAfterOwnedRoutingCleanup(t *testing.T) {
	root := filepath.Join(t.TempDir(), "active")
	otherRoot := filepath.Join(t.TempDir(), "other")
	original, err := LoadOrCreateCA(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(otherRoot); err != nil {
		t.Fatal(err)
	}
	foreignKey, err := os.ReadFile(filepath.Join(otherRoot, "ca", "wfca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ca", "wfca.key"), foreignKey, 0o600); err != nil {
		t.Fatal(err)
	}

	snap := ConfigSnapshot{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	clearCalls := 0
	routingCleared := false
	result := initializeTLSCA(root, snap, func(proxyAddr, dashboardAddr, certPath string) error {
		clearCalls++
		if proxyAddr != snap.ProxyAddr || dashboardAddr != snap.DashboardAddr || certPath != filepath.Join(root, "ca", "wfca.crt") {
			t.Fatalf("unexpected cleanup target: proxy=%q dashboard=%q cert=%q", proxyAddr, dashboardAddr, certPath)
		}
		if _, err := LoadOrCreateCA(root); err == nil || !strings.Contains(err.Error(), "do not match") {
			t.Fatalf("CA material was reset before routing cleanup: %v", err)
		}
		routingCleared = true
		return nil
	}, func(certPath string) error {
		if !routingCleared {
			t.Fatal("CA trust cleanup ran before routing cleanup")
		}
		if certPath != filepath.Join(root, "ca", "wfca.crt") {
			t.Fatalf("unexpected trust cleanup target: %q", certPath)
		}
		if _, err := LoadOrCreateCA(root); err == nil || !strings.Contains(err.Error(), "do not match") {
			t.Fatalf("CA material was reset before trust cleanup: %v", err)
		}
		return nil
	})
	if result.Err != nil || result.CA == nil || result.RecoveredFrom == nil {
		t.Fatalf("startup repair result = %+v", result)
	}
	if clearCalls != 1 {
		t.Fatalf("routing cleanup calls = %d, want 1", clearCalls)
	}
	if caIdentityForCertificate(result.CA.caCert) == caIdentityForCertificate(original.caCert) {
		t.Fatal("startup repair retained the invalid CA identity")
	}
	leaf, err := result.CA.LeafCert("claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.Leaf.CheckSignatureFrom(result.CA.caCert); err != nil {
		t.Fatalf("repaired CA cannot sign a valid leaf: %v", err)
	}

	second := initializeTLSCA(root, snap, func(string, string, string) error {
		clearCalls++
		return nil
	}, func(string) error {
		t.Fatal("healthy restart unexpectedly removed CA trust")
		return nil
	})
	if second.Err != nil || second.CA == nil || second.RecoveredFrom != nil || clearCalls != 1 {
		t.Fatalf("healthy restart unexpectedly ran recovery: result=%+v clearCalls=%d", second, clearCalls)
	}
}

func TestInitializeTLSCAPreservesInvalidPairWhenRoutingCleanupFails(t *testing.T) {
	root := filepath.Join(t.TempDir(), "active")
	otherRoot := filepath.Join(t.TempDir(), "other")
	if _, err := LoadOrCreateCA(root); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(otherRoot); err != nil {
		t.Fatal(err)
	}
	foreignKey, err := os.ReadFile(filepath.Join(otherRoot, "ca", "wfca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ca", "wfca.key"), foreignKey, 0o600); err != nil {
		t.Fatal(err)
	}

	result := initializeTLSCA(root, ConfigSnapshot{}, func(string, string, string) error {
		return errors.New("registry denied cleanup")
	}, func(string) error {
		t.Fatal("trust cleanup must not run when routing cleanup failed")
		return nil
	})
	if result.CA != nil || result.Err == nil || result.RecoveredFrom == nil || !strings.Contains(result.Err.Error(), "registry denied cleanup") {
		t.Fatalf("unexpected failed cleanup result: %+v", result)
	}
	if _, err := LoadOrCreateCA(root); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("failed cleanup should preserve the invalid pair for retry, got %v", err)
	}
}

func TestInitializeTLSCAPreservesInvalidPairWhenTrustCleanupFails(t *testing.T) {
	root := filepath.Join(t.TempDir(), "active")
	otherRoot := filepath.Join(t.TempDir(), "other")
	if _, err := LoadOrCreateCA(root); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(otherRoot); err != nil {
		t.Fatal(err)
	}
	foreignKey, err := os.ReadFile(filepath.Join(otherRoot, "ca", "wfca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ca", "wfca.key"), foreignKey, 0o600); err != nil {
		t.Fatal(err)
	}

	result := initializeTLSCA(root, ConfigSnapshot{}, func(string, string, string) error {
		return nil
	}, func(string) error {
		return errors.New("trusted root is busy")
	})
	if result.CA != nil || result.Err == nil || result.RecoveredFrom == nil || !strings.Contains(result.Err.Error(), "trusted root is busy") {
		t.Fatalf("unexpected failed trust cleanup result: %+v", result)
	}
	if _, err := LoadOrCreateCA(root); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("failed trust cleanup should preserve the invalid pair for retry, got %v", err)
	}
}

func TestConcurrentTLSCAInitializationPublishesOneStablePair(t *testing.T) {
	root := t.TempDir()
	const clients = 12
	start := make(chan struct{})
	results := make(chan tlsCAStartupResult, clients)
	for i := 0; i < clients; i++ {
		go func() {
			<-start
			results <- initializeTLSCA(root, ConfigSnapshot{}, func(string, string, string) error {
				return errors.New("healthy concurrent initialization must not clear routing")
			}, func(string) error {
				return errors.New("healthy concurrent initialization must not remove trust")
			})
		}()
	}
	close(start)
	var identity caCertificateIdentity
	for i := 0; i < clients; i++ {
		result := <-results
		if result.Err != nil || result.CA == nil || result.RecoveredFrom != nil {
			t.Fatalf("concurrent initialization %d failed: %+v", i+1, result)
		}
		current := caIdentityForCertificate(result.CA.caCert)
		if i == 0 {
			identity = current
		} else if current != identity {
			t.Fatalf("concurrent initialization returned multiple CA identities: %v and %v", identity, current)
		}
	}
	reloaded, err := LoadOrCreateCA(root)
	if err != nil {
		t.Fatalf("reload concurrent CA pair: %v", err)
	}
	if caIdentityForCertificate(reloaded.caCert) != identity {
		t.Fatal("disk CA identity differs from concurrent clients")
	}
}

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
