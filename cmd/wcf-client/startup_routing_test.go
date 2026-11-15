package main

import (
	"errors"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	startupTestProxyAddr     = "127.0.0.1:18400"
	startupTestDashboardAddr = "127.0.0.1:18401"
	startupTestCAPath        = "ca.pem"
)

func TestPolicyReconciliationInactiveInspectionDoesNotReportMutation(t *testing.T) {
	if !systemProxySupported() {
		t.Skip("native routing is unavailable")
	}
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth()}
	dashboard := newDashboardRoutingTest(t, harness)
	dashboard.recordTrustResult("previous-trust-result", "preserved diagnostic", false)
	dashboard.routingHooks.inspect = func(string, string) systemProxyHealth {
		status := dashboard.routingStatusSnapshot()
		if status.Busy || status.Operation != "" || status.TrustCode != "previous-trust-result" {
			t.Fatalf("read-only policy inspection changed mutation status: %+v", status)
		}
		if dashboard.beginRoutingOperation("enabling_routing") {
			dashboard.finishRoutingOperation()
			t.Fatal("policy inspection did not serialize concurrent routing changes")
		}
		return inactiveDashboardRoutingHealth()
	}
	if err := dashboard.reconcileSystemProxyPolicy(systemProxyPolicy{TrafficMode: "all"}); err != nil {
		t.Fatal(err)
	}
	if len(harness.calls) != 0 {
		t.Fatalf("inactive policy reconciliation mutated native state: %v", harness.calls)
	}
	if !dashboard.beginRoutingOperation("enabling_routing") {
		t.Fatal("read-only reconciliation retained the routing lock")
	}
	dashboard.finishRoutingOperation()
}

func TestPolicyReconciliationReportsMutationBeforeChangingActiveRouting(t *testing.T) {
	if !systemProxySupported() {
		t.Skip("native routing is unavailable")
	}
	harness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth()}
	dashboard := newDashboardRoutingTest(t, harness)
	setProxy := dashboard.routingHooks.setProxy
	dashboard.routingHooks.setProxy = func(proxyAddr, dashboardAddr, certPath string) error {
		status := dashboard.routingStatusSnapshot()
		if !status.Busy || status.Operation != "reconciling_policy_routing" {
			t.Fatalf("native policy mutation was not reported: %+v", status)
		}
		return setProxy(proxyAddr, dashboardAddr, certPath)
	}
	if err := dashboard.reconcileSystemProxyPolicy(systemProxyPolicy{TrafficMode: "all"}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(harness.calls, []string{"set-proxy"}) {
		t.Fatalf("active policy reconciliation calls: %v", harness.calls)
	}
	if status := dashboard.routingStatusSnapshot(); status.Busy || status.Operation != "" {
		t.Fatalf("policy reconciliation retained mutation status: %+v", status)
	}
}

func activateDashboardForTest(t *testing.T, harness *dashboardRoutingHarness,
	mayInstallTrust bool,
) (*Dashboard, bool, error) {
	t.Helper()
	dashboard := newDashboardRoutingTest(t, harness)
	enabled, err := dashboard.activateStartupRouting(
		startupTestProxyAddr, startupTestDashboardAddr, startupTestCAPath, mayInstallTrust,
	)
	return dashboard, enabled, err
}

func assertStartupDarwinRecordedKeychainCleanup(t *testing.T, detail string) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	if !strings.Contains(detail, "Keychain recorded by WCF") ||
		!strings.Contains(detail, "administrator confirmation may be required") ||
		strings.Contains(detail, "login Keychain") || strings.Contains(detail, "System Keychain") ||
		strings.Contains(detail, "administrator cleanup") {
		t.Fatalf("startup cleanup copy excludes recorded legacy Keychain ownership: %q", detail)
	}
}

func TestDefaultRoutingEligibilityFollowsClientModeLifecycle(t *testing.T) {
	tests := []struct {
		name string
		snap ConfigSnapshot
		want bool
	}{
		{name: "unconfigured", snap: ConfigSnapshot{}},
		{name: "guest", snap: ConfigSnapshot{Mode: "guest"}, want: true},
		{name: "selfserve signed out", snap: ConfigSnapshot{Mode: "selfserve"}},
		{name: "selfserve authenticated", snap: ConfigSnapshot{Mode: "selfserve", AuthToken: "token"}, want: true},
		{name: "organization unenrolled", snap: ConfigSnapshot{Mode: "org"}},
		{name: "organization enrolled", snap: ConfigSnapshot{
			Mode: "org", TenantURL: "https://tenant.example", AppID: "app-1",
		}, want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldAutoActivateRouting(test.snap); got != test.want {
				t.Fatalf("shouldAutoActivateRouting(%+v) = %t, want %t", test.snap, got, test.want)
			}
		})
	}
}

func TestStartupMissingTrustSkipsWithoutBootstrapPermission(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth()}
	_, enabled, err := activateDashboardForTest(t, harness, false)
	if err != nil || enabled || len(harness.calls) != 0 {
		t.Fatalf("noninteractive startup enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
}

func TestStartupRestoresRoutingWithExistingTrustWithoutBootstrapPermission(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth(), trusted: true}
	_, enabled, err := activateDashboardForTest(t, harness, false)
	if err != nil || !enabled || !reflect.DeepEqual(harness.calls, []string{"set-proxy"}) {
		t.Fatalf("trusted startup enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
}

func TestStartupAcceptsReadyRoutingWithExistingTrustWithoutMutation(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	_, enabled, err := activateDashboardForTest(t, harness, false)
	if err != nil || !enabled || len(harness.calls) != 0 {
		t.Fatalf("ready trusted startup enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
}

func TestStartupInstallsMissingTrustBeforeRoutingWhenPermitted(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true,
	}
	_, enabled, err := activateDashboardForTest(t, harness, true)
	if err != nil || !enabled || !reflect.DeepEqual(harness.calls, []string{"install-trust", "set-proxy"}) {
		t.Fatalf("startup activation enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
}

func TestStartupDoesNotRouteWhenTrustRepairFails(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installErr: errors.New("administrator approval canceled"),
	}
	_, enabled, err := activateDashboardForTest(t, harness, true)
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, []string{"install-trust"}) {
		t.Fatalf("unsafe startup activation enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
}

func TestStartupRechecksTrustAndRemovesUnverifiedInstall(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth()}
	dashboard, enabled, err := activateDashboardForTest(t, harness, true)
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, []string{"install-trust", "remove-trust"}) {
		t.Fatalf("unverified trust enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
	status := dashboard.routingStatusSnapshot()
	if status.TrustCode != caTrustInstallFailedCode || status.TrustCleanupRequired {
		t.Fatalf("unverified trust status = %+v", status)
	}
}

func TestStartupVerificationFailureUsesRecordedKeychainCleanupCopy(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing:   inactiveDashboardRoutingHealth(),
		removeErr: errors.New("injected trust cleanup failure"), removeSetsCleanup: true,
	}
	dashboard, enabled, err := activateDashboardForTest(t, harness, true)
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, []string{"install-trust", "remove-trust"}) {
		t.Fatalf("unverified trust cleanup enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
	status := dashboard.routingStatusSnapshot()
	if status.TrustCode != caTrustCleanupRequiredCode || !status.TrustCleanupRequired {
		t.Fatalf("unverified trust cleanup status = %+v", status)
	}
	assertStartupDarwinRecordedKeychainCleanup(t, status.TrustDetail)
}

func TestStartupRejectsForeignRoutingBeforeTrustMutation(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: systemProxyHealth{
		State: routingStateDeploymentBlocked, Code: "foreign_pac_deployment_blocked",
		Detail: "A managed PAC is already configured.",
	}}
	_, enabled, err := activateDashboardForTest(t, harness, true)
	if err == nil || enabled || len(harness.calls) != 0 {
		t.Fatalf("foreign routing preflight enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
}

func TestStartupPreservesForeignRoutingExposedByPartialCleanup(t *testing.T) {
	foreign := systemProxyHealth{
		State: routingStateDeploymentBlocked, Code: "foreign_pac_deployment_blocked",
		Detail: "A managed PAC remains configured.",
	}
	harness := &dashboardRoutingHarness{
		routing: systemProxyHealth{
			State: routingStatePartial, Partial: true, Code: "routing_partial_coverage",
			Detail: "WCF and foreign routing overlap.",
		},
		clearResult: &foreign,
	}
	_, enabled, err := activateDashboardForTest(t, harness, true)
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, []string{"clear-proxy"}) {
		t.Fatalf("foreign post-cleanup routing enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
	if harness.routing.State != routingStateDeploymentBlocked {
		t.Fatalf("foreign routing was not preserved: %+v", harness.routing)
	}
}

func TestStartupRejectsCleanupMarkerWithoutMutation(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), cleanupRequired: true,
	}
	dashboard, enabled, err := activateDashboardForTest(t, harness, true)
	if err == nil || enabled || len(harness.calls) != 0 {
		t.Fatalf("cleanup-marker startup enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
	status := dashboard.routingStatusSnapshot()
	if status.TrustCode != caTrustCleanupRequiredCode || !status.TrustCleanupRequired {
		t.Fatalf("cleanup marker status = %+v", status)
	}
	assertStartupDarwinRecordedKeychainCleanup(t, status.TrustDetail)
}

func TestStartupClearsPartialOwnedRoutingBeforeRestore(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: systemProxyHealth{
			State: routingStatePartial, Partial: true, Code: "routing_partial_coverage",
			Detail: "Only part of WCF routing is active.",
		},
		trusted: true,
	}
	_, enabled, err := activateDashboardForTest(t, harness, false)
	if err != nil || !enabled || !reflect.DeepEqual(harness.calls, []string{"clear-proxy", "set-proxy"}) {
		t.Fatalf("partial routing restore enabled=%t calls=%v err=%v", enabled, harness.calls, err)
	}
}

func TestStartupRoutingFailureRollsBackNewTrust(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true,
		setErr: errors.New("PAC publication interrupted"),
	}
	_, enabled, err := activateDashboardForTest(t, harness, true)
	wantCalls := []string{"install-trust", "set-proxy", "clear-proxy", "remove-trust"}
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, wantCalls) {
		t.Fatalf("startup rollback enabled=%t calls=%v want=%v err=%v", enabled, harness.calls, wantCalls, err)
	}
	if harness.trusted || !routingIsInactive(harness.routing) {
		t.Fatalf("startup rollback left protection residue: %+v", harness)
	}
}

func TestStartupPostconditionFailureRollsBackNewTrust(t *testing.T) {
	partial := systemProxyHealth{
		State: routingStatePartial, Partial: true, Code: "routing_partial_coverage",
		Detail: "Only part of WCF routing is active.",
	}
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true, setResult: &partial,
	}
	_, enabled, err := activateDashboardForTest(t, harness, true)
	wantCalls := []string{"install-trust", "set-proxy", "clear-proxy", "remove-trust"}
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, wantCalls) {
		t.Fatalf("postcondition rollback enabled=%t calls=%v want=%v err=%v", enabled, harness.calls, wantCalls, err)
	}
}

func TestStartupIncompleteRoutingRollbackRetainsTrustAndRequiresCleanup(t *testing.T) {
	partial := systemProxyHealth{
		State: routingStatePartial, Partial: true, Code: "routing_partial_coverage",
		Detail: "Only part of WCF routing is active.",
	}
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true,
		setResult: &partial, clearErr: errors.New("environment cleanup interrupted"),
	}
	dashboard, enabled, err := activateDashboardForTest(t, harness, true)
	wantCalls := []string{"install-trust", "set-proxy", "clear-proxy"}
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, wantCalls) {
		t.Fatalf("incomplete rollback enabled=%t calls=%v want=%v err=%v", enabled, harness.calls, wantCalls, err)
	}
	status := dashboard.routingStatusSnapshot()
	if !harness.trusted || status.TrustCode != "routing_and_trust_cleanup_required" || !status.TrustCleanupRequired {
		t.Fatalf("incomplete rollback lost fail-safe state: status=%+v harness=%+v", status, harness)
	}
	assertStartupDarwinRecordedKeychainCleanup(t, status.TrustDetail)
}

func TestStartupRollbackPersistsFailedNewTrustCleanup(t *testing.T) {
	partial := systemProxyHealth{
		State: routingStatePartial, Partial: true, Code: "routing_partial_coverage",
		Detail: "Only part of WCF routing is active.",
	}
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true, setResult: &partial,
		removeErr: errors.New("root trust removal interrupted"), removeMakesUntrusted: true, removeSetsCleanup: true,
	}
	dashboard, enabled, err := activateDashboardForTest(t, harness, true)
	wantCalls := []string{"install-trust", "set-proxy", "clear-proxy", "remove-trust"}
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, wantCalls) {
		t.Fatalf("trust-cleanup rollback enabled=%t calls=%v want=%v err=%v", enabled, harness.calls, wantCalls, err)
	}
	status := dashboard.routingStatusSnapshot()
	if status.TrustCode != caTrustCleanupRequiredCode || !status.TrustCleanupRequired {
		t.Fatalf("failed startup trust cleanup status = %+v", status)
	}
	assertStartupDarwinRecordedKeychainCleanup(t, status.TrustDetail)
}

func TestStartupFailureNeverRemovesPreexistingTrust(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), trusted: true,
		setErr: errors.New("PAC publication interrupted"),
	}
	_, enabled, err := activateDashboardForTest(t, harness, false)
	wantCalls := []string{"set-proxy", "clear-proxy"}
	if err == nil || enabled || !reflect.DeepEqual(harness.calls, wantCalls) || !harness.trusted {
		t.Fatalf("preexisting trust rollback enabled=%t calls=%v trusted=%t err=%v", enabled, harness.calls, harness.trusted, err)
	}
}

func TestDashboardStartupRoutingSerializesHTTPMutation(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth()}
	dashboard := newDashboardRoutingTest(t, harness)
	installStarted := make(chan struct{})
	releaseInstall := make(chan struct{})
	dashboard.routingHooks.installTrust = func(string) error {
		harness.calls = append(harness.calls, "install-trust")
		close(installStarted)
		<-releaseInstall
		harness.trusted = true
		return nil
	}

	type startupResult struct {
		enabled bool
		err     error
	}
	resultCh := make(chan startupResult, 1)
	go func() {
		enabled, err := dashboard.activateStartupRouting(
			startupTestProxyAddr, startupTestDashboardAddr, startupTestCAPath, true,
		)
		resultCh <- startupResult{enabled: enabled, err: err}
	}()

	select {
	case <-installStarted:
	case <-time.After(time.Second):
		t.Fatal("startup trust installation did not begin")
	}
	status := dashboard.routingStatusSnapshot()
	if !status.Busy || status.Operation != "awaiting_administrator" {
		t.Fatalf("startup routing status = %+v, want serialized administrator operation", status)
	}
	recorder, response := postDashboardRouting(t, dashboard, true)
	if recorder.Code != http.StatusConflict || response.Code != "routing_operation_in_progress" {
		t.Fatalf("concurrent HTTP status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"install-trust"}) {
		t.Fatalf("concurrent HTTP request mutated startup transaction: calls=%v", harness.calls)
	}

	close(releaseInstall)
	select {
	case result := <-resultCh:
		if result.err != nil || !result.enabled {
			t.Fatalf("startup routing enabled=%t err=%v", result.enabled, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("startup routing did not finish")
	}
	if !reflect.DeepEqual(harness.calls, []string{"install-trust", "set-proxy"}) {
		t.Fatalf("serialized startup mutation order = %v", harness.calls)
	}
	if status := dashboard.routingStatusSnapshot(); status.Busy || status.Operation != "" || status.TrustCleanupRequired {
		t.Fatalf("completed startup routing status = %+v", status)
	}
}
