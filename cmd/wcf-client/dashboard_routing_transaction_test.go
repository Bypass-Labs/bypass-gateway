package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

type dashboardRoutingHarness struct {
	routing              systemProxyHealth
	trusted              bool
	cleanupRequired      bool
	installMakesTrusted  bool
	removeMakesUntrusted bool
	removeSetsCleanup    bool
	installErr           error
	setErr               error
	clearErr             error
	removeErr            error
	setResult            *systemProxyHealth
	clearResult          *systemProxyHealth
	calls                []string
}

func (h *dashboardRoutingHarness) hooks() *dashboardRoutingHooks {
	return &dashboardRoutingHooks{
		supported:    func() bool { return true },
		inspect:      func(string, string) systemProxyHealth { return h.routing },
		isTrusted:    func(string) bool { return h.trusted },
		cleanupTrust: func() bool { return h.cleanupRequired },
		installTrust: func(string) error {
			h.calls = append(h.calls, "install-trust")
			if h.installMakesTrusted {
				h.trusted = true
			}
			return h.installErr
		},
		setProxy: func(string, string, string) error {
			h.calls = append(h.calls, "set-proxy")
			if h.setResult != nil {
				h.routing = *h.setResult
			} else if h.setErr == nil {
				h.routing = readyDashboardRoutingHealth()
			}
			return h.setErr
		},
		clearProxy: func(string, string, string) error {
			h.calls = append(h.calls, "clear-proxy")
			if h.clearResult != nil {
				h.routing = *h.clearResult
			} else if h.clearErr == nil {
				h.routing = inactiveDashboardRoutingHealth()
			}
			return h.clearErr
		},
		removeTrust: func(string) error {
			h.calls = append(h.calls, "remove-trust")
			if h.removeSetsCleanup {
				h.cleanupRequired = true
			}
			if h.removeErr == nil || h.removeMakesUntrusted {
				h.trusted = false
			}
			if h.removeErr == nil {
				h.cleanupRequired = false
			}
			return h.removeErr
		},
	}
}

func inactiveDashboardRoutingHealth() systemProxyHealth {
	return systemProxyHealth{
		State: routingStateInactive, Code: "routing_inactive",
		Detail: "WCF system routing is not active.",
	}
}

func readyDashboardRoutingHealth() systemProxyHealth {
	return systemProxyHealth{
		State: routingStateReady, Ready: true, Code: "routing_ready",
		Detail: "WCF browser and process routing are active.",
	}
}

func newDashboardRoutingTest(t *testing.T, harness *dashboardRoutingHarness) *Dashboard {
	t.Helper()
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Mode: "selfserve", ProxyAddr: "127.0.0.1:18400", DashboardAddr: "127.0.0.1:18401",
		path: filepath.Join(t.TempDir(), "client-config.json"),
	}
	return &Dashboard{cfg: cfg, proxy: NewProxy(cfg, ca), routingHooks: harness.hooks()}
}

type dashboardMutationTestResponse struct {
	OK                      bool   `json:"ok"`
	Enabled                 bool   `json:"enabled"`
	Code                    string `json:"code"`
	RoutingState            string `json:"routing_state"`
	TLSTrustState           string `json:"tls_trust_state"`
	TLSTrustCleanupRequired bool   `json:"tls_trust_cleanup_required"`
}

func postDashboardRouting(t *testing.T, dashboard *Dashboard, enable bool) (*httptest.ResponseRecorder, dashboardMutationTestResponse) {
	t.Helper()
	body := `{"enable":false}`
	if enable {
		body = `{"enable":true}`
	}
	recorder := httptest.NewRecorder()
	dashboard.handleProxyEnv(recorder, httptest.NewRequest(http.MethodPost, "/api/proxy-env", strings.NewReader(body)))
	var response dashboardMutationTestResponse
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, recorder.Body.String())
	}
	return recorder, response
}

func TestDashboardEnablePublishesRoutingOnlyAfterExactTrust(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true,
	}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, true)

	if recorder.Code != http.StatusOK || !response.OK || !response.Enabled {
		t.Fatalf("enable status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"install-trust", "set-proxy"}) {
		t.Fatalf("mutation order = %v", harness.calls)
	}
	if response.TLSTrustState != dashboardTrustStateTrusted || !harness.trusted || !harness.routing.Ready {
		t.Fatalf("protection postcondition was not reached: response=%+v harness=%+v", response, harness)
	}
}

func TestGuestModeSelectionEnablesFullCaptureWithoutSeparateDashboardAction(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true,
	}
	dashboard := newDashboardRoutingTest(t, harness)
	recorder := httptest.NewRecorder()
	dashboard.handleMode(
		recorder,
		httptest.NewRequest(http.MethodPost, "/api/mode", strings.NewReader(`{"mode":"guest"}`)),
	)

	var response struct {
		OK             bool   `json:"ok"`
		RoutingEnabled bool   `json:"routing_enabled"`
		RoutingError   string `json:"routing_error"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
		t.Fatalf("decode response: %v body=%s", err, recorder.Body.String())
	}
	if recorder.Code != http.StatusOK || !response.OK || !response.RoutingEnabled || response.RoutingError != "" {
		t.Fatalf("guest mode status=%d response=%+v", recorder.Code, response)
	}
	if !reflect.DeepEqual(harness.calls, []string{
		"clear-proxy", "remove-trust", "install-trust", "set-proxy",
	}) {
		t.Fatalf("guest default-routing mutation order = %v", harness.calls)
	}
	if dashboard.cfg.GetMode() != "guest" || dashboard.proxy.trafficMode() != "all" ||
		!dashboard.proxy.RequiresFullInterceptionScope() || !harness.routing.Ready || !harness.trusted {
		t.Fatalf("guest default capture was not fully activated: cfg=%+v harness=%+v", dashboard.cfg.Snapshot(), harness)
	}
}

func TestDashboardEnableRejectsHelperSuccessWithoutExactTrust(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth()}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, true)

	if recorder.Code != http.StatusInternalServerError || response.Code != caTrustInstallFailedCode {
		t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"install-trust", "remove-trust"}) {
		t.Fatalf("unverified trust mutation order = %v", harness.calls)
	}
	if harness.routing.Ready || response.TLSTrustState != dashboardTrustStateAbsent {
		t.Fatalf("routing was published without exact trust: response=%+v harness=%+v", response, harness)
	}
}

func TestDashboardEnablePreflightsDeploymentConflictBeforeTrust(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: systemProxyHealth{
		State: routingStateDeploymentBlocked, Code: "foreign_pac_deployment_blocked",
		Detail: "A managed PAC is already configured.",
	}}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, true)

	if recorder.Code != http.StatusConflict || response.Code != "foreign_pac_deployment_blocked" {
		t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if len(harness.calls) != 0 {
		t.Fatalf("preflight conflict mutated trust or routing: %v", harness.calls)
	}
}

func TestDashboardDisableClearsRoutingBeforeRemovingTrust(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, false)

	if recorder.Code != http.StatusOK || !response.OK || response.Enabled {
		t.Fatalf("disable status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"clear-proxy", "remove-trust"}) {
		t.Fatalf("disable mutation order = %v", harness.calls)
	}
	if harness.trusted || !routingIsInactive(harness.routing) {
		t.Fatalf("disable postcondition was not reached: %+v", harness)
	}
}

func TestDashboardDisableRetainsTrustWhenRoutingCleanupFails(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: readyDashboardRoutingHealth(), trusted: true, clearErr: errors.New("registry unavailable"),
	}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, false)

	if recorder.Code != http.StatusConflict || response.Code != "routing_cleanup_required" {
		t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"clear-proxy"}) || !harness.trusted {
		t.Fatalf("trust was removed while routing remained active: %+v", harness)
	}
}

func TestDashboardDisableRetainsTrustForWCFEnvironmentResidue(t *testing.T) {
	residue := systemProxyHealth{
		State: routingStatePartial, Partial: true, Code: "foreign_routing_configuration_partial_coverage",
		Detail: "A concurrently edited environment file still contains WCF routing values.",
	}
	harness := &dashboardRoutingHarness{
		routing: readyDashboardRoutingHealth(), trusted: true, clearResult: &residue,
	}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, false)

	if recorder.Code != http.StatusConflict || response.Code != "routing_cleanup_required" ||
		response.RoutingState != string(routingStatePartial) {
		t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"clear-proxy"}) || !harness.trusted {
		t.Fatalf("trust was removed while WCF environment residue remained: %+v", harness)
	}
}

func TestDashboardDisableTreatsForeignOnlyDeploymentBlockAsWCFInactive(t *testing.T) {
	foreignOnly := systemProxyHealth{
		State: routingStateDeploymentBlocked, Code: "foreign_pac_deployment_blocked",
		Detail: "A managed PAC is already configured.",
	}
	harness := &dashboardRoutingHarness{
		routing: readyDashboardRoutingHealth(), trusted: true, clearResult: &foreignOnly,
	}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, false)

	if recorder.Code != http.StatusOK || !response.OK || response.Enabled {
		t.Fatalf("disable status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"clear-proxy", "remove-trust"}) || harness.trusted {
		t.Fatalf("foreign-only state prevented WCF cleanup: %+v", harness)
	}
	if response.RoutingState != string(routingStateDeploymentBlocked) {
		t.Fatalf("routing state = %q, want deployment block", response.RoutingState)
	}
}

func TestDashboardTrustRemovalNeverMasksDurableCleanupMarker(t *testing.T) {
	for _, test := range []struct {
		name   string
		direct bool
	}{
		{name: "disable transaction"},
		{name: "direct endpoint", direct: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			routing := readyDashboardRoutingHealth()
			if test.direct {
				routing = inactiveDashboardRoutingHealth()
			}
			harness := &dashboardRoutingHarness{
				routing: routing, cleanupRequired: true,
				removeErr: errors.New("administrator canceled cleanup"),
			}
			dashboard := newDashboardRoutingTest(t, harness)
			recorder := httptest.NewRecorder()
			var response dashboardMutationTestResponse
			if test.direct {
				dashboard.handleTLSInspect(recorder, httptest.NewRequest(http.MethodPost, "/api/tls-inspect",
					strings.NewReader(`{"action":"remove"}`)))
				if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
					t.Fatal(err)
				}
			} else {
				recorder, response = postDashboardRouting(t, dashboard, false)
			}
			if recorder.Code != http.StatusConflict || response.Code != caTrustCleanupRequiredCode ||
				!response.TLSTrustCleanupRequired {
				t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
			}
			wantCalls := []string{"remove-trust"}
			if !test.direct {
				wantCalls = []string{"clear-proxy", "remove-trust"}
			}
			if !reflect.DeepEqual(harness.calls, wantCalls) {
				t.Fatalf("mutation calls = %v, want %v", harness.calls, wantCalls)
			}
		})
	}
}

func TestDashboardRollbackPreservesCleanupMarkerAfterPartialRoutingMutation(t *testing.T) {
	partial := systemProxyHealth{
		State: routingStatePartial, Partial: true, Code: "routing_partial_coverage",
		Detail: "Only part of WCF routing is active.",
	}
	inactive := inactiveDashboardRoutingHealth()
	harness := &dashboardRoutingHarness{
		routing: inactiveDashboardRoutingHealth(), installMakesTrusted: true,
		setErr: errors.New("PAC publication interrupted"), setResult: &partial,
		clearErr: errors.New("cleanup reported an error"), clearResult: &inactive,
		removeErr: errors.New("root removal incomplete"), removeMakesUntrusted: true, removeSetsCleanup: true,
	}
	dashboard := newDashboardRoutingTest(t, harness)

	recorder, response := postDashboardRouting(t, dashboard, true)

	if recorder.Code != http.StatusConflict || response.Code != caTrustCleanupRequiredCode ||
		!response.TLSTrustCleanupRequired {
		t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"install-trust", "set-proxy", "clear-proxy", "remove-trust"}) {
		t.Fatalf("rollback order = %v", harness.calls)
	}
	statusRecorder := httptest.NewRecorder()
	dashboard.handleStatus(statusRecorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var status statusResponse
	if err := json.NewDecoder(statusRecorder.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if !status.TLSTrustCleanup || status.TLSTrustCode != caTrustCleanupRequiredCode {
		t.Fatalf("durable cleanup status was lost: %+v", status)
	}
}

func TestDashboardTrustFailuresExposeDeterministicStates(t *testing.T) {
	for _, test := range []struct {
		name        string
		err         error
		wantStatus  int
		wantCode    string
		wantCleanup bool
	}{
		{
			name: "approval canceled", err: &caTrustOperationError{
				Code: caTrustApprovalCanceledCode, Err: errors.New("canceled"),
			}, wantStatus: http.StatusConflict, wantCode: caTrustApprovalCanceledCode,
		},
		{
			name: "helper timeout", err: &caTrustOperationError{
				Code: caTrustHelperTimeoutCode, Err: errors.New("timeout"),
			}, wantStatus: http.StatusGatewayTimeout, wantCode: caTrustHelperTimeoutCode,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth(), installErr: test.err}
			dashboard := newDashboardRoutingTest(t, harness)
			recorder, response := postDashboardRouting(t, dashboard, true)
			if recorder.Code != test.wantStatus || response.Code != test.wantCode ||
				response.TLSTrustCleanupRequired != test.wantCleanup {
				t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
			}
			if len(harness.calls) != 1 || harness.calls[0] != "install-trust" || harness.routing.Ready {
				t.Fatalf("failed trust operation published routing: %+v", harness)
			}

			statusRecorder := httptest.NewRecorder()
			dashboard.handleStatus(statusRecorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
			var status statusResponse
			if err := json.NewDecoder(statusRecorder.Body).Decode(&status); err != nil {
				t.Fatal(err)
			}
			if status.TLSTrustCode != test.wantCode || status.TLSTrustCleanup != test.wantCleanup {
				t.Fatalf("status did not retain trust recovery state: %+v", status)
			}
		})
	}
}

func TestDashboardDirectTrustRemovalRequiresKnownInactiveRouting(t *testing.T) {
	for _, routing := range []systemProxyHealth{
		readyDashboardRoutingHealth(),
		{State: routingStatePartial, Partial: true, Code: "routing_partial_coverage"},
		{State: routingStateError, Code: "routing_inspection_failed"},
	} {
		harness := &dashboardRoutingHarness{routing: routing, trusted: true}
		dashboard := newDashboardRoutingTest(t, harness)
		recorder := httptest.NewRecorder()
		dashboard.handleTLSInspect(recorder, httptest.NewRequest(http.MethodPost, "/api/tls-inspect",
			strings.NewReader(`{"action":"remove"}`)))
		var response dashboardMutationTestResponse
		if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		if recorder.Code != http.StatusConflict || response.Code != "routing_must_be_disabled" {
			t.Fatalf("routing=%+v status=%d body=%s", routing, recorder.Code, recorder.Body.String())
		}
		if len(harness.calls) != 0 || !harness.trusted {
			t.Fatalf("direct removal mutated active/unknown routing: routing=%+v harness=%+v", routing, harness)
		}
	}
}

func TestDashboardRejectsConcurrentRoutingMutation(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth()}
	dashboard := newDashboardRoutingTest(t, harness)
	dashboard.routingMu.Lock()
	recorder, response := postDashboardRouting(t, dashboard, true)
	dashboard.routingMu.Unlock()

	if recorder.Code != http.StatusConflict || response.Code != "routing_operation_in_progress" {
		t.Fatalf("status=%d response=%+v body=%s", recorder.Code, response, recorder.Body.String())
	}
	if len(harness.calls) != 0 {
		t.Fatalf("concurrent request mutated routing: %v", harness.calls)
	}
}

func TestDashboardLogoutDisablesRoutingAndTrustBeforeClearingIdentity(t *testing.T) {
	harness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	dashboard := newDashboardRoutingTest(t, harness)
	dashboard.cfg.Mode = "org"
	dashboard.cfg.TenantURL = "https://tenant.example"
	dashboard.cfg.TenantID = "tenant-1"
	dashboard.cfg.AppID = "app-1"
	dashboard.cfg.AuthToken = "token"
	oldEnforcer := NewPolicyEnforcer(dashboard.cfg)
	dashboard.proxy.SetEnforcer(oldEnforcer)

	recorder := httptest.NewRecorder()
	dashboard.handleLogout(recorder, httptest.NewRequest(http.MethodPost, "/api/logout", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("logout status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if !reflect.DeepEqual(harness.calls, []string{"clear-proxy", "remove-trust"}) {
		t.Fatalf("logout cleanup order = %v", harness.calls)
	}
	if snap := dashboard.cfg.Snapshot(); snap.Mode != "" || snap.TenantURL != "" || snap.AuthToken != "" {
		t.Fatalf("logout retained identity: %+v", snap)
	}
	if dashboard.proxy.Enforcer() != nil {
		t.Fatal("logout retained the old tenant enforcer")
	}
}

func TestDashboardLogoutPreservesIdentityWhenRoutingCannotBeCleared(t *testing.T) {
	harness := &dashboardRoutingHarness{
		routing: readyDashboardRoutingHealth(), trusted: true,
		clearErr: errors.New("registry unavailable"),
	}
	dashboard := newDashboardRoutingTest(t, harness)
	dashboard.cfg.Mode = "org"
	dashboard.cfg.TenantURL = "https://tenant.example"
	dashboard.cfg.AppID = "app-1"
	dashboard.cfg.AuthToken = "token"
	oldEnforcer := NewPolicyEnforcer(dashboard.cfg)
	dashboard.proxy.SetEnforcer(oldEnforcer)
	t.Cleanup(dashboard.proxy.ClearEnforcer)
	before := dashboard.cfg.Snapshot()

	recorder := httptest.NewRecorder()
	dashboard.handleLogout(recorder, httptest.NewRequest(http.MethodPost, "/api/logout", nil))

	if recorder.Code != http.StatusConflict {
		t.Fatalf("logout status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if got := dashboard.cfg.Snapshot(); got != before {
		t.Fatalf("failed cleanup changed identity: got %+v want %+v", got, before)
	}
	if dashboard.proxy.Enforcer() != oldEnforcer || !harness.trusted {
		t.Fatal("failed routing cleanup removed protection state")
	}
	if !reflect.DeepEqual(harness.calls, []string{"clear-proxy"}) {
		t.Fatalf("failed cleanup calls = %v", harness.calls)
	}
}

func TestDashboardIdentityChangesRejectConcurrentRoutingOperation(t *testing.T) {
	for _, test := range []struct {
		name string
		call func(*Dashboard, *httptest.ResponseRecorder)
	}{
		{
			name: "logout",
			call: func(dashboard *Dashboard, recorder *httptest.ResponseRecorder) {
				dashboard.handleLogout(recorder, httptest.NewRequest(http.MethodPost, "/api/logout", nil))
			},
		},
		{
			name: "mode change",
			call: func(dashboard *Dashboard, recorder *httptest.ResponseRecorder) {
				dashboard.handleMode(recorder, httptest.NewRequest(http.MethodPost, "/api/mode",
					strings.NewReader(`{"mode":"guest"}`)))
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
			dashboard := newDashboardRoutingTest(t, harness)
			dashboard.cfg.Mode = "org"
			dashboard.cfg.TenantURL = "https://tenant.example"
			dashboard.cfg.AppID = "app-1"
			dashboard.cfg.AuthToken = "token"
			before := dashboard.cfg.Snapshot()
			dashboard.routingMu.Lock()
			recorder := httptest.NewRecorder()
			test.call(dashboard, recorder)
			dashboard.routingMu.Unlock()

			if recorder.Code != http.StatusConflict {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			if got := dashboard.cfg.Snapshot(); got != before {
				t.Fatalf("concurrent operation changed identity: got %+v want %+v", got, before)
			}
			if len(harness.calls) != 0 {
				t.Fatalf("concurrent operation mutated system state: %v", harness.calls)
			}
		})
	}
}

func TestDashboardDisclosesDeviceTrustAndSingleDisableTransaction(t *testing.T) {
	html := string(dashboardHTML)
	for _, required := range []string{
		"function deviceTrustApprovalRequired(s)",
		"Windows will request administrator approval",
		"Trusted Root Certification Authorities for this device",
		"every Windows user on this device",
		"Linux will request administrator approval",
		"system trust store",
		"Other users' Chromium profiles are not changed",
		"supported Chromium trust is configured only for this signed-in user",
		"macOS may ask you to unlock or confirm the current default login Keychain",
		"Bypass Gateway Client will not modify the System Keychain",
		"Waiting for Keychain confirmation",
		"Complete or cancel the login-Keychain confirmation",
		"Keychain cleanup required",
		"CA trust recorded by Bypass Gateway Client",
		"Keychain or administrator confirmation",
		"Routing will be turned off before trust is removed",
		"tls_trust_cleanup_required",
		"Finish cleanup",
		"if (cleaning) await postJSON('/api/tls-inspect', { action: 'remove' })",
		"else await postJSON('/api/proxy-env', { enable: !disabling })",
		"var routingError = s.routing_state === 'error'",
		"var routingMayBeActive = routingActive || routingError",
		"else if (routingMayBeActive)",
		"Disable routing to restore a known-safe state",
	} {
		if !strings.Contains(html, required) {
			t.Errorf("dashboard trust transaction UI is missing %q", required)
		}
	}
	if strings.Contains(html, "else if (disabling) {\n      var trustResult = await postJSON('/api/tls-inspect'") {
		t.Fatal("dashboard still splits normal disable across routing and trust requests")
	}
}

func TestDashboardTrustCleanupCopyMatchesPlatformOwnership(t *testing.T) {
	message := dashboardTrustCleanupRequiredMessage("Routing is off")
	_, _, failureMessage, cleanupRequired := trustOperationFailure(
		&caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.New("retained trust")},
		"remove", false, true,
	)
	if !cleanupRequired {
		t.Fatal("cleanup-required trust failure was not retained")
	}
	if runtime.GOOS == "darwin" {
		for _, value := range []string{message, failureMessage, dashboardRoutingAndTrustCleanupRequiredMessage()} {
			if !strings.Contains(value, "Keychain") || strings.Contains(value, "administrator cleanup") ||
				strings.Contains(value, "device CA trust") || strings.Contains(value, "current default") ||
				strings.Contains(value, "login Keychain") {
				t.Fatalf("macOS cleanup copy does not describe recorded Keychain ownership: %q", value)
			}
		}
		if !strings.Contains(message, "recorded by WCF") {
			t.Fatalf("macOS cleanup copy does not identify the persisted Keychain: %q", message)
		}
		return
	}
	if runtime.GOOS == "linux" {
		for _, value := range []string{message, failureMessage} {
			if !strings.Contains(value, "/var/lib/wcf-client/ca-trust-ownership.json") ||
				!strings.Contains(value, "PolicyKit") || !strings.Contains(value, "Choose Disable") {
				t.Fatalf("Linux cleanup copy does not identify the protected record and approval: %q", value)
			}
		}
		return
	}
	if !strings.Contains(message, "administrator cleanup") ||
		!strings.Contains(dashboardRoutingAndTrustCleanupRequiredMessage(), "device CA trust") {
		t.Fatalf("device-wide cleanup copy changed unexpectedly: %q", message)
	}
}

func TestDashboardDarwinCleanupCopyCoversLegacySystemKeychainOwnership(t *testing.T) {
	values := []string{
		dashboardTrustCleanupRequiredMessageForPlatform("Routing is off", "darwin"),
		dashboardRoutingAndTrustCleanupRequiredMessageForPlatform("darwin"),
	}
	for _, value := range values {
		if !strings.Contains(value, "Keychain recorded by WCF") ||
			!strings.Contains(value, "administrator confirmation may be required") ||
			strings.Contains(value, "login Keychain") || strings.Contains(value, "System Keychain") {
			t.Fatalf("Darwin cleanup copy excludes a recorded legacy System Keychain: %q", value)
		}
	}
}

func TestStartupClearsOwnedRoutingWhenExactTrustIsMissing(t *testing.T) {
	routing := readyDashboardRoutingHealth()
	var calls []string
	cleared, err := reconcileStartupRoutingTrust("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string, string) systemProxyHealth { return routing },
		func(string, string, string) error {
			calls = append(calls, "clear")
			routing = inactiveDashboardRoutingHealth()
			return nil
		},
		func(string) bool { return false },
	)
	if err != nil || !cleared || !reflect.DeepEqual(calls, []string{"clear"}) {
		t.Fatalf("startup reconciliation = cleared=%t calls=%v err=%v", cleared, calls, err)
	}
}

func TestStartupAcceptsConclusiveInactivePostconditionDespiteCleanupError(t *testing.T) {
	routing := readyDashboardRoutingHealth()
	cleared, err := reconcileStartupRoutingTrust(
		"127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string, string) systemProxyHealth { return routing },
		func(string, string, string) error {
			routing = inactiveDashboardRoutingHealth()
			return errors.New("non-routing CA environment cleanup failed")
		},
		func(string) bool { return false },
	)
	if err != nil || !cleared {
		t.Fatalf("conclusive startup cleanup = cleared=%t err=%v", cleared, err)
	}
}

func TestStartupDisablesInterceptionWhenOwnedRoutingCannotBeCleared(t *testing.T) {
	routing := readyDashboardRoutingHealth()
	cleared, err := reconcileStartupRoutingTrust("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string, string) systemProxyHealth { return routing },
		func(string, string, string) error { return errors.New("registry unavailable") },
		func(string) bool { return false },
	)
	if err == nil || cleared {
		t.Fatalf("uncleared startup routing was accepted: cleared=%t err=%v", cleared, err)
	}
}
