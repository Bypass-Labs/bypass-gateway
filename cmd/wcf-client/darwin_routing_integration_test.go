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
	done         chan struct{}
	err          error
	mu           sync.Mutex
	releases     int
	releaseErr   error
	afterRelease func()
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
	if lease.afterRelease != nil {
		lease.afterRelease()
	}
	return lease.releaseErr
}

type testDarwinRoutingWatchdog struct {
	done         chan struct{}
	err          error
	triggerErr   error
	terminateErr error
	mu           sync.Mutex
	cleanups     int
	terminations int
	disarms      int
}

func (watchdog *testDarwinRoutingWatchdog) Done() <-chan struct{} { return watchdog.done }
func (watchdog *testDarwinRoutingWatchdog) Err() error            { return watchdog.err }
func (watchdog *testDarwinRoutingWatchdog) TriggerCleanup(context.Context) error {
	watchdog.mu.Lock()
	watchdog.cleanups++
	watchdog.mu.Unlock()
	return watchdog.triggerErr
}
func (watchdog *testDarwinRoutingWatchdog) Disarm(context.Context) error {
	watchdog.mu.Lock()
	watchdog.disarms++
	watchdog.mu.Unlock()
	return nil
}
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

type testDarwinBrokerLifecycle struct {
	leases     []*testDarwinRoutingLease
	watchdogs  []*testDarwinRoutingWatchdog
	acquireErr error
	recoveries int
}

func installTestDarwinBrokerLifecycle(t *testing.T, host *fakeDarwinRoutingHost) *testDarwinBrokerLifecycle {
	t.Helper()
	installTestDarwinRoutingGeneration(t, 42, nil, nil)
	previousAcquire, previousWatchdog, previousRecover := darwinRoutingAcquireLease, darwinRoutingStartEnvironmentWatchdog, darwinRoutingRecover
	fixture := &testDarwinBrokerLifecycle{}
	darwinRoutingDirectPACForTests = false
	darwinRoutingAcquireLease = func(_ context.Context, pacURL string) (darwinRoutingLeaseHandle, error) {
		if fixture.acquireErr != nil {
			return nil, fixture.acquireErr
		}
		lease := &testDarwinRoutingLease{done: make(chan struct{})}
		for _, service := range host.services {
			service.pacURL, service.pacOn = pacURL, true
		}
		lease.afterRelease = func() {
			for _, service := range host.services {
				if service.pacURL == pacURL {
					service.pacURL, service.pacOn = "", false
				}
			}
		}
		fixture.leases = append(fixture.leases, lease)
		return lease, nil
	}
	darwinRoutingStartEnvironmentWatchdog = func() (darwinRoutingEnvironmentWatchdogHandle, error) {
		watchdog := &testDarwinRoutingWatchdog{done: make(chan struct{})}
		fixture.watchdogs = append(fixture.watchdogs, watchdog)
		return watchdog, nil
	}
	darwinRoutingRecover = func(context.Context) error { fixture.recoveries++; return nil }
	t.Cleanup(func() {
		darwinRoutingMu.Lock()
		darwinActiveRoutingGeneration++
		darwinActiveRoutingLease, darwinActiveRoutingWatchdog = nil, nil
		darwinRoutingAcquireLease, darwinRoutingStartEnvironmentWatchdog, darwinRoutingRecover = previousAcquire, previousWatchdog, previousRecover
		for _, lease := range fixture.leases {
			select {
			case <-lease.done:
			default:
				close(lease.done)
			}
		}
		for _, watchdog := range fixture.watchdogs {
			select {
			case <-watchdog.done:
			default:
				close(watchdog.done)
			}
		}
		darwinRoutingMu.Unlock()
	})
	return fixture
}

func TestDarwinPACRevisionRotationRetiresOldGenerationBeforeNewOwnership(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	installDarwinRoutingTestHook(t, host)
	fixture := installTestDarwinBrokerLifecycle(t, host)
	policy := systemProxyPolicy{TrafficMode: "all_plus_exclusions", PACRevision: strings.Repeat("a", 64),
		HostExclusions: []clientTrafficExclusion{{Type: "host", Value: "old.example"}}}
	set := func() error {
		return setSystemProxyForPolicyViaBroker("127.0.0.1:8400", "127.0.0.1:8401", localCACertPath(), policy)
	}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	oldGeneration := darwinActiveRoutingGeneration
	if err := set(); err != nil {
		t.Fatal(err)
	}
	if len(fixture.leases) != 1 || fixture.recoveries != 0 {
		t.Fatal("unchanged PAC unnecessarily rotated native ownership")
	}
	policy.PACRevision = strings.Repeat("b", 64)
	policy.HostExclusions = []clientTrafficExclusion{{Type: "host", Value: "new.example"}}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	if len(fixture.leases) != 2 || fixture.leases[0].releases != 1 || fixture.watchdogs[0].disarms != 1 || fixture.recoveries != 1 {
		t.Fatal("new revision did not completely retire its predecessor")
	}
	close(fixture.leases[0].done)
	// Exercise the old monitor after new ownership has committed. Both this
	// observer and the actual detached monitor must refuse the new generation.
	monitorDarwinRoutingGeneration(fixture.leases[0], fixture.watchdogs[0], oldGeneration)
	if fixture.watchdogs[0].cleanups != 0 || darwinActiveRoutingLease != fixture.leases[1] ||
		host.environment["NO_PROXY"] != "new.example,.new.example" {
		t.Fatal("retired generation erased the new routing ownership")
	}
	if health := inspectSystemProxyForPolicyViaBroker("127.0.0.1:8400", "127.0.0.1:8401", policy); !health.Ready {
		t.Fatalf("rotated PAC is not ready: %+v", health)
	}
}

func TestDarwinPACRevisionRotationFailureLeavesNoNewOwnedRoute(t *testing.T) {
	for _, failure := range []string{"release", "acquire"} {
		t.Run(failure, func(t *testing.T) {
			host := newFakeDarwinRoutingHost("Wi-Fi")
			installDarwinRoutingTestHook(t, host)
			fixture := installTestDarwinBrokerLifecycle(t, host)
			policy := systemProxyPolicy{TrafficMode: "all", PACRevision: strings.Repeat("a", 64)}
			set := func() error {
				return setSystemProxyForPolicyViaBroker("127.0.0.1:8400", "127.0.0.1:8401", localCACertPath(), policy)
			}
			if err := set(); err != nil {
				t.Fatal(err)
			}
			if failure == "release" {
				fixture.leases[0].releaseErr = errors.New("injected retirement failure")
			} else {
				fixture.acquireErr = errors.New("injected acquisition failure")
			}
			policy.PACRevision = strings.Repeat("b", 64)
			if err := set(); err == nil {
				t.Fatal("failed rotation was accepted")
			}
			if len(fixture.leases) != 1 || darwinActiveRoutingLease != nil || host.services["Wi-Fi"].pacOn {
				t.Fatal("failed rotation left an active owned route")
			}
			for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS"} {
				if host.environment[name] != "" {
					t.Fatalf("failed rotation left owned %s", name)
				}
			}
			if _, exists, err := loadDarwinRoutingOwnership(); err != nil || exists {
				t.Fatalf("failed rotation left durable ownership: exists=%v err=%v", exists, err)
			}
		})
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

func TestDarwinPolicyRotationWaitsForConcurrentStatusInspection(t *testing.T) {
	for _, stage := range []string{"preflight", "postcondition"} {
		t.Run(stage, func(t *testing.T) {
			host := newFakeDarwinRoutingHost("Wi-Fi")
			installDarwinRoutingTestHook(t, host)
			cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
			proxy := NewProxy(cfg, nil)
			enforcer := NewPolicyEnforcer(cfg)
			bundle := validDesktopPolicyBundle()
			bundle.TrafficModes = map[string]string{clientTrafficOS(): "all_plus_exclusions"}
			bundle.TrafficExclusions = map[string][]clientTrafficExclusion{clientTrafficOS(): {
				{Type: "host", Value: "old.example"},
			}}
			if err := enforcer.applyPolicyBundleAt(bundle, time.Unix(1, 0), "test"); err != nil {
				t.Fatal(err)
			}
			proxy.SetEnforcer(enforcer)
			t.Cleanup(proxy.ClearEnforcer)
			dashboard := &Dashboard{cfg: cfg, proxy: proxy}
			installTestDarwinBrokerLifecycle(t, host)
			setProxy := dashboard.resolvedRoutingHooks().setProxy
			if err := setProxy(cfg.ProxyAddr, cfg.DashboardAddr, localCACertPath()); err != nil {
				t.Fatal(err)
			}
			contended := make(chan struct{})
			releaseInspection := make(chan struct{})
			inspectionDone := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseInspection) }) }
			holdInspection := func() {
				go func() {
					darwinRoutingMu.Lock()
					close(contended)
					<-releaseInspection
					darwinRoutingMu.Unlock()
					close(inspectionDone)
				}()
				<-contended
			}
			cleared := make(chan struct{}, 1)
			dashboard.routingHooks = &dashboardRoutingHooks{
				setProxy: func(proxyAddr, dashboardAddr, certPath string) error {
					err := setProxy(proxyAddr, dashboardAddr, certPath)
					if err == nil && stage == "postcondition" {
						holdInspection()
					}
					return err
				},
				clearProxy: func(string, string, string) error {
					cleared <- struct{}{}
					return errors.New("unexpected cleanup during healthy policy rotation")
				},
			}
			dashboard.bindSystemProxyPolicyReconciler(enforcer)
			if stage == "preflight" {
				holdInspection()
			}
			bundle.BundleVersion = "pb_rotation_next"
			bundle.TrafficExclusions = map[string][]clientTrafficExclusion{clientTrafficOS(): {
				{Type: "host", Value: "new.example"},
			}}
			result := make(chan error, 1)
			rotationDone := make(chan struct{})
			go func() {
				defer close(rotationDone)
				result <- enforcer.applyPolicyBundleAt(bundle, time.Unix(2, 0), "test")
			}()
			t.Cleanup(func() {
				release()
				select {
				case <-rotationDone:
				case <-time.After(2 * time.Second):
					t.Error("rotation did not exit after releasing the test inspection")
				}
				select {
				case <-contended:
					<-inspectionDone
				default:
				}
			})
			select {
			case <-contended:
			case err := <-result:
				t.Fatalf("rotation ended before concurrent inspection: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("rotation never reached inspection")
			}
			var earlyErr error
			early := false
			select {
			case earlyErr = <-result:
				early = true
			case <-time.After(100 * time.Millisecond):
			}
			release()
			if early {
				t.Fatalf("policy rotation rejected a concurrent status inspection: %v", earlyErr)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("policy rotation failed after inspection finished: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("policy rotation did not resume after inspection finished")
			}
			select {
			case <-cleared:
				t.Fatal("healthy policy rotation cleared native routing")
			default:
			}
			if got := host.environment["NO_PROXY"]; got != "new.example,.new.example" {
				t.Fatalf("rotated process exclusions = %q", got)
			}
			if enforcer.SystemProxyPolicy().HostExclusions[0].Value != "new.example" {
				t.Fatal("new policy was not published")
			}
			if health := inspectSystemProxyForPolicy(cfg.ProxyAddr, cfg.DashboardAddr,
				dashboard.systemProxyPolicySnapshot()); !health.Ready {
				t.Fatalf("published policy routing is not ready: %+v", health)
			}
		})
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

func TestDarwinPolicyReconcileCannotConsumeBackgroundRoutingLoss(t *testing.T) {
	for _, background := range []string{"1", ""} {
		t.Run("background="+background, func(t *testing.T) {
			t.Setenv(darwinBackgroundServiceEnvironment, background)
			host := newFakeDarwinRoutingHost("Wi-Fi")
			installDarwinRoutingTestHook(t, host)
			fixture := installTestDarwinBrokerLifecycle(t, host)
			cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
			proxy := NewProxy(cfg, nil)
			enforcer := NewPolicyEnforcer(cfg)
			bundle := validDesktopPolicyBundle()
			if err := enforcer.applyPolicyBundleAt(bundle, time.Unix(1, 0), "test"); err != nil {
				t.Fatal(err)
			}
			proxy.SetEnforcer(enforcer)
			t.Cleanup(proxy.ClearEnforcer)
			dashboard := &Dashboard{cfg: cfg, proxy: proxy}
			if err := dashboard.resolvedRoutingHooks().setProxy(cfg.ProxyAddr, cfg.DashboardAddr, localCACertPath()); err != nil {
				t.Fatal(err)
			}
			clearProxy := dashboard.resolvedRoutingHooks().clearProxy
			dashboard.routingHooks = &dashboardRoutingHooks{
				clearProxy: func(proxyAddr, dashboardAddr, certPath string) error {
					err := clearProxy(proxyAddr, dashboardAddr, certPath)
					select {
					case failure := <-routingLifecycleFailures:
						t.Fatalf("restart was reported before reconciliation cleanup returned: %v", failure)
					default:
					}
					return err
				},
			}
			dashboard.bindSystemProxyPolicyReconciler(enforcer)
			lease, watchdog := fixture.leases[0], fixture.watchdogs[0]
			generation := darwinActiveRoutingGeneration
			// Reconciliation observes the failed lease before its monitor runs. Real
			// lease exchanges publish their error before closing Done, and a monitor
			// can also wait behind the reconciliation's native routing lock.
			lease.err = errors.New("broker connection ended")
			if err := enforcer.applyPolicyBundleAt(bundle, time.Unix(2, 0), "test"); err == nil {
				t.Fatal("failed native lease unexpectedly accepted a policy refresh")
			}
			close(lease.done)
			monitorDarwinRoutingGeneration(lease, watchdog, generation)
			if darwinActiveRoutingLease != nil {
				t.Fatal("failed policy reconciliation retained the native lease")
			}
			if darwinRoutingRestartCommitted != (background == "1") {
				t.Fatal("restart commitment does not match background lifecycle")
			}
			select {
			case err := <-routingLifecycleFailures:
				if background != "1" {
					t.Fatalf("foreground reconciliation requested an automatic restart: %v", err)
				}
				if !errors.Is(err, lease.err) {
					t.Fatalf("restart lost its original routing failure: %v", err)
				}
			default:
				if background == "1" {
					t.Fatal("policy cleanup consumed routing loss without restarting the background client")
				}
			}
		})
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
