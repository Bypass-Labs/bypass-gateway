package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Exercise the Python consumers against the actual public status handler. No
// native trust, routing, service, or network changes are made by these hooks.
func TestDashboardStatusMatchesSmokeQualificationModes(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for cross-language smoke readiness coverage")
	}
	harness := &dashboardRoutingHarness{routing: inactiveDashboardRoutingHealth()}
	dashboard := newDashboardRoutingTest(t, harness)
	dashboard.cfg.Mode = "org"
	dashboard.cfg.AppID = "app-readiness"
	dashboard.cfg.AuthToken = "synthetic-readiness-token"
	dashboard.cfg.TenantURL = "https://tenant.example"
	dashboard.cfg.DeviceID = "readiness-device"
	enforcer := NewPolicyEnforcer(dashboard.cfg)
	enforcer.synced = true
	enforcer.policyVersion = "pv_readiness"
	enforcer.bundleVersion = "pb_readiness"
	dashboard.proxy.SetEnforcer(enforcer)
	t.Cleanup(dashboard.proxy.ClearEnforcer)

	statuses := make(map[string]json.RawMessage)
	read := func(name string) {
		t.Helper()
		recorder := httptest.NewRecorder()
		dashboard.handleStatus(recorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("status %s: %d", name, recorder.Code)
		}
		statuses[name] = append(json.RawMessage(nil), recorder.Body.Bytes()...)
	}
	read("isolated")
	harness.routing = systemProxyHealth{State: routingStateError, Code: "routing_inspection_busy"}
	read("isolated_busy")
	harness.trusted = true
	read("native_busy")
	harness.routing = readyDashboardRoutingHealth()
	read("native")
	harness.cleanupRequired = true
	read("cleanup_required")
	harness.cleanupRequired = false
	harness.routing = systemProxyHealth{State: routingStatePartial, Partial: true, Code: "routing_partial_coverage"}
	read("partial")
	harness.routing = systemProxyHealth{State: routingStateError, Code: "routing_foreign_owner"}
	read("foreign")
	harness.trusted = false
	harness.routing = readyDashboardRoutingHealth()
	read("untrusted_native")
	harness.routing = inactiveDashboardRoutingHealth()
	enforcer.mu.Lock()
	enforcer.synced = false
	enforcer.mu.Unlock()
	read("unsynced_isolated")

	if len(harness.calls) != 0 {
		t.Fatalf("status reads mutated native routing: %v", harness.calls)
	}
	payload, err := json.Marshal(statuses)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, python, filepath.Join("..", "..", "scripts", "qa", "test_linux_desktop_readiness.py"), "--production-status")
	command.Stdin = bytes.NewReader(payload)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Python readiness consumers rejected production status: %v\n%s", err, output)
	}
	t.Log(string(output))
}
