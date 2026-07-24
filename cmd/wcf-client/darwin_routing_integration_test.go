//go:build darwin

package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type testDarwinRoutingLease struct {
	done     chan struct{}
	err      error
	mu       sync.Mutex
	releases int
}

func (lease *testDarwinRoutingLease) Done() <-chan struct{} { return lease.done }
func (lease *testDarwinRoutingLease) Err() error            { return lease.err }
func (lease *testDarwinRoutingLease) Check(context.Context) error {
	return lease.err
}
func (lease *testDarwinRoutingLease) Release(context.Context) error {
	lease.mu.Lock()
	lease.releases++
	lease.mu.Unlock()
	return nil
}

type testDarwinRoutingWatchdog struct {
	done         chan struct{}
	err          error
	triggerErr   error
	terminateErr error
	mu           sync.Mutex
	cleanups     int
	terminations int
}

func (watchdog *testDarwinRoutingWatchdog) Done() <-chan struct{} { return watchdog.done }
func (watchdog *testDarwinRoutingWatchdog) Err() error            { return watchdog.err }
func (watchdog *testDarwinRoutingWatchdog) TriggerCleanup(context.Context) error {
	watchdog.mu.Lock()
	watchdog.cleanups++
	watchdog.mu.Unlock()
	return watchdog.triggerErr
}
func (watchdog *testDarwinRoutingWatchdog) Disarm(context.Context) error { return nil }
func (watchdog *testDarwinRoutingWatchdog) Terminate() error {
	watchdog.mu.Lock()
	watchdog.terminations++
	watchdog.mu.Unlock()
	return watchdog.terminateErr
}

func drainRoutingLifecycleFailures() {
	for {
		select {
		case <-routingLifecycleFailures:
		default:
			return
		}
	}
}

func installTestDarwinRoutingGeneration(t *testing.T, generation uint64,
	lease darwinRoutingLeaseHandle, watchdog darwinRoutingEnvironmentWatchdogHandle,
) {
	t.Helper()
	darwinRoutingMu.Lock()
	previousLease := darwinActiveRoutingLease
	previousPACURL := darwinActiveRoutingPACURL
	previousWatchdog := darwinActiveRoutingWatchdog
	previousGeneration := darwinActiveRoutingGeneration
	previousRestartCommitted := darwinRoutingRestartCommitted
	previousCleanup := darwinRoutingCleanupAfterLeaseLoss
	darwinActiveRoutingLease = lease
	darwinActiveRoutingPACURL = "http://127.0.0.1:8401/proxy.pac"
	darwinActiveRoutingWatchdog = watchdog
	darwinActiveRoutingGeneration = generation
	darwinRoutingRestartCommitted = false
	darwinRoutingCleanupAfterLeaseLoss = func() error { return nil }
	darwinRoutingMu.Unlock()
	t.Cleanup(func() {
		darwinRoutingMu.Lock()
		darwinActiveRoutingLease = previousLease
		darwinActiveRoutingPACURL = previousPACURL
		darwinActiveRoutingWatchdog = previousWatchdog
		darwinActiveRoutingGeneration = previousGeneration
		darwinRoutingRestartCommitted = previousRestartCommitted
		darwinRoutingCleanupAfterLeaseLoss = previousCleanup
		darwinRoutingMu.Unlock()
		drainRoutingLifecycleFailures()
	})
}

func waitForMonitor(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("routing generation monitor did not finish")
	}
}

func TestDarwinRoutingInspectionDoesNotQueueBehindNativeMutation(t *testing.T) {
	darwinRoutingMu.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			darwinRoutingMu.Unlock()
		}
	})

	result := make(chan systemProxyHealth, 1)
	go func() {
		result <- inspectSystemProxyForPolicyViaBroker(
			"127.0.0.1:8400",
			"127.0.0.1:8401",
			systemProxyPolicy{TrafficMode: "ai_only"},
		)
	}()

	select {
	case health := <-result:
		if health.State != routingStateError || health.Code != "routing_inspection_busy" || health.Ready {
			t.Fatalf("busy routing inspection = %#v, want immediate fail-closed status", health)
		}
	case <-time.After(250 * time.Millisecond):
		darwinRoutingMu.Unlock()
		locked = false
		<-result
		t.Fatal("read-only routing inspection queued behind the native mutation lock")
	}
}

func TestDarwinRoutingLossRestartsBackgroundLifecycle(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	drainRoutingLifecycleFailures()
	lease := &testDarwinRoutingLease{done: make(chan struct{}), err: errors.New("broker lease ended")}
	watchdog := &testDarwinRoutingWatchdog{done: make(chan struct{})}
	installTestDarwinRoutingGeneration(t, 41, lease, watchdog)

	done := make(chan struct{})
	go func() {
		monitorDarwinRoutingGeneration(lease, watchdog, 41)
		close(done)
	}()
	close(lease.done)
	waitForMonitor(t, done)

	select {
	case err := <-routingLifecycleFailures:
		if err == nil || !errors.Is(err, lease.err) {
			t.Fatalf("lifecycle failure = %v, want broker lease error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("background routing loss did not request a lifecycle restart")
	}
	watchdog.mu.Lock()
	cleanups := watchdog.cleanups
	watchdog.mu.Unlock()
	if cleanups != 1 {
		t.Fatalf("watchdog cleanups = %d, want 1", cleanups)
	}
	darwinRoutingMu.Lock()
	activeLease, activeWatchdog := darwinActiveRoutingLease, darwinActiveRoutingWatchdog
	darwinRoutingMu.Unlock()
	if activeLease != nil || activeWatchdog != nil {
		t.Fatal("failed routing generation remained active")
	}
	if !darwinRoutingRestartCommitted {
		t.Fatal("background routing loss did not atomically commit the process restart")
	}
	if err := setSystemProxyForPolicyViaBroker("invalid", "invalid", "invalid", systemProxyPolicy{}); err == nil ||
		!strings.Contains(err.Error(), "committed to a fail-safe restart") {
		t.Fatalf("routing enable after restart commitment = %v", err)
	}
}

func TestDarwinRoutingLossKeepsForegroundProcessDirect(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "")
	drainRoutingLifecycleFailures()
	lease := &testDarwinRoutingLease{done: make(chan struct{}), err: errors.New("broker lease ended")}
	watchdog := &testDarwinRoutingWatchdog{done: make(chan struct{})}
	installTestDarwinRoutingGeneration(t, 52, lease, watchdog)

	done := make(chan struct{})
	go func() {
		monitorDarwinRoutingGeneration(lease, watchdog, 52)
		close(done)
	}()
	close(lease.done)
	waitForMonitor(t, done)
	select {
	case err := <-routingLifecycleFailures:
		t.Fatalf("foreground routing loss requested process restart: %v", err)
	default:
	}
}

func TestDarwinRetiredGenerationDoesNotRestartLifecycle(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	drainRoutingLifecycleFailures()
	lease := &testDarwinRoutingLease{done: make(chan struct{}), err: errors.New("retired lease ended")}
	watchdog := &testDarwinRoutingWatchdog{done: make(chan struct{})}
	installTestDarwinRoutingGeneration(t, 64, nil, nil)

	done := make(chan struct{})
	go func() {
		monitorDarwinRoutingGeneration(lease, watchdog, 63)
		close(done)
	}()
	close(lease.done)
	waitForMonitor(t, done)
	select {
	case err := <-routingLifecycleFailures:
		t.Fatalf("retired generation requested process restart: %v", err)
	default:
	}
	watchdog.mu.Lock()
	cleanups := watchdog.cleanups
	watchdog.mu.Unlock()
	if cleanups != 0 {
		t.Fatalf("retired generation cleanups = %d, want 0", cleanups)
	}
}

func TestDarwinWatchdogLossReleasesLeaseAndRestartsBackgroundLifecycle(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	drainRoutingLifecycleFailures()
	lease := &testDarwinRoutingLease{done: make(chan struct{})}
	watchdogErr := errors.New("watchdog ended")
	watchdog := &testDarwinRoutingWatchdog{done: make(chan struct{}), err: watchdogErr}
	installTestDarwinRoutingGeneration(t, 71, lease, watchdog)

	done := make(chan struct{})
	go func() {
		monitorDarwinRoutingGeneration(lease, watchdog, 71)
		close(done)
	}()
	close(watchdog.done)
	waitForMonitor(t, done)
	select {
	case err := <-routingLifecycleFailures:
		if !errors.Is(err, watchdogErr) {
			t.Fatalf("lifecycle failure = %v, want watchdog error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("watchdog loss did not request a lifecycle restart")
	}
	lease.mu.Lock()
	releases := lease.releases
	lease.mu.Unlock()
	if releases != 1 {
		t.Fatalf("lease releases = %d, want 1", releases)
	}
	watchdog.mu.Lock()
	cleanups := watchdog.cleanups
	watchdog.mu.Unlock()
	if cleanups != 0 {
		t.Fatalf("dead watchdog cleanup calls = %d, want 0", cleanups)
	}
}

func TestDarwinBothEndedPrefersWatchdogRecovery(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	drainRoutingLifecycleFailures()
	lease := &testDarwinRoutingLease{done: make(chan struct{}), err: errors.New("lease ended")}
	watchdogErr := errors.New("watchdog ended")
	watchdog := &testDarwinRoutingWatchdog{done: make(chan struct{}), err: watchdogErr}
	installTestDarwinRoutingGeneration(t, 81, lease, watchdog)
	close(lease.done)
	close(watchdog.done)

	done := make(chan struct{})
	go func() {
		monitorDarwinRoutingGeneration(lease, watchdog, 81)
		close(done)
	}()
	waitForMonitor(t, done)
	select {
	case err := <-routingLifecycleFailures:
		if !errors.Is(err, watchdogErr) || errors.Is(err, lease.err) {
			t.Fatalf("both-ended lifecycle failure = %v, want deterministic watchdog error", err)
		}
	case <-time.After(time.Second):
		t.Fatal("both-ended generation did not request a lifecycle restart")
	}
	lease.mu.Lock()
	releases := lease.releases
	lease.mu.Unlock()
	if releases != 1 {
		t.Fatalf("both-ended lease releases = %d, want 1", releases)
	}
}

func TestDarwinCleanupFailureStillCommitsRestart(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	drainRoutingLifecycleFailures()
	lease := &testDarwinRoutingLease{done: make(chan struct{}), err: errors.New("lease ended")}
	triggerErr := errors.New("watchdog cleanup failed")
	fallbackErr := errors.New("fallback cleanup failed")
	watchdog := &testDarwinRoutingWatchdog{done: make(chan struct{}), triggerErr: triggerErr}
	installTestDarwinRoutingGeneration(t, 91, lease, watchdog)
	darwinRoutingCleanupAfterLeaseLoss = func() error { return fallbackErr }

	done := make(chan struct{})
	go func() {
		monitorDarwinRoutingGeneration(lease, watchdog, 91)
		close(done)
	}()
	close(lease.done)
	waitForMonitor(t, done)
	select {
	case err := <-routingLifecycleFailures:
		if !errors.Is(err, triggerErr) || !errors.Is(err, fallbackErr) {
			t.Fatalf("cleanup failure event = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cleanup failure did not request a lifecycle restart")
	}
	if !darwinRoutingRestartCommitted {
		t.Fatal("cleanup failure did not retain the restart commitment")
	}
	watchdog.mu.Lock()
	terminations := watchdog.terminations
	watchdog.mu.Unlock()
	if terminations != 1 {
		t.Fatalf("watchdog terminations = %d, want 1", terminations)
	}
}

func TestDarwinRoutingHandleValidationRejectsNil(t *testing.T) {
	if err := liveDarwinRoutingLeaseError(nil); err == nil {
		t.Fatal("nil routing lease was accepted")
	}
	if err := liveDarwinRoutingWatchdogError(nil); err == nil {
		t.Fatal("nil routing watchdog was accepted")
	}
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	drainRoutingLifecycleFailures()
	monitorDarwinRoutingGeneration(nil, nil, 1)
	select {
	case err := <-routingLifecycleFailures:
		if err == nil {
			t.Fatal("nil handle monitor emitted a nil lifecycle failure")
		}
	case <-time.After(time.Second):
		t.Fatal("nil handle monitor did not fail safely")
	}
}
