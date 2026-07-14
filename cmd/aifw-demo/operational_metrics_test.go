package main

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/aifw/aifw/internal/controlplane"
)

func TestOperationalMetricsAreBoundedAndTenantScoped(t *testing.T) {
	metrics := newOperationalMetrics()
	var workers sync.WaitGroup
	for range 20 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			metrics.recordEnrollmentFailure("attacker-controlled-value")
			metrics.recordPolicyPublicationFailure("tenant-a", http.StatusConflict)
			metrics.recordRuleOutcomes("tenant-a", []runtimeRuleOutcome{{Outcome: "monitor"}, {Outcome: "block"}, {Outcome: "invalid"}})
			metrics.recordOverrideUsage("tenant-a", ruleActionMonitor)
		}()
	}
	workers.Wait()
	metrics.recordPolicyPublicationFailure("tenant-b", http.StatusInternalServerError)

	a := metrics.snapshot("tenant-a")
	if a.Scope != "current_gateway_process" || a.EnrollmentFailures["other"] != 20 ||
		a.PolicyPublicationFailures["conflict"] != 20 || a.PolicyPublicationFailures["internal"] != 0 ||
		a.RuleMatches["monitor"] != 20 || a.RuleMatches["block"] != 20 || a.OverrideUsage["monitor"] != 20 {
		t.Fatalf("tenant-a metrics=%+v", a)
	}
	if keys := sortedMetricKeys(a.EnrollmentFailures); len(keys) != 1 || keys[0] != "other" {
		t.Fatalf("unbounded enrollment labels=%v", keys)
	}
	b := metrics.snapshot("tenant-b")
	if b.PolicyPublicationFailures["internal"] != 1 || b.PolicyPublicationFailures["conflict"] != 0 ||
		b.RuleMatches["monitor"] != 0 || b.OverrideUsage["monitor"] != 0 {
		t.Fatalf("tenant-b metrics leaked tenant-a values: %+v", b)
	}
}

func TestOperationalMetricsEndpointRequiresTenantAdministrator(t *testing.T) {
	server := newPolicyManagementTestServer()
	server.rt.operationalMetrics().recordRuleOutcomes("acme", []runtimeRuleOutcome{{Outcome: "monitor"}})

	request := func(principal controlplane.Principal) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/admin/operational-metrics?tenant_id=acme", nil)
		req = req.WithContext(controlplane.WithPrincipal(req.Context(), principal))
		res := httptest.NewRecorder()
		server.handleAdminOperationalMetrics(res, req)
		return res
	}
	viewer := request(controlplane.Principal{Subject: "viewer", Roles: []string{"viewer"}, Tenants: []string{"acme"}})
	if viewer.Code != http.StatusForbidden {
		t.Fatalf("viewer status=%d body=%s", viewer.Code, viewer.Body.String())
	}
	wrongTenant := request(controlplane.Principal{Subject: "admin", Roles: []string{"admin"}, Tenants: []string{"other"}})
	if wrongTenant.Code != http.StatusForbidden {
		t.Fatalf("wrong-tenant status=%d body=%s", wrongTenant.Code, wrongTenant.Body.String())
	}
	admin := request(controlplane.Principal{Subject: "admin", Roles: []string{"admin"}, Tenants: []string{"acme"}})
	if admin.Code != http.StatusOK {
		t.Fatalf("admin status=%d body=%s", admin.Code, admin.Body.String())
	}
	snapshot := decodePolicyResponse[operationalMetricsSnapshot](t, admin)
	if snapshot.TenantID != "acme" || snapshot.RuleMatches["monitor"] != 1 {
		t.Fatalf("metrics response=%+v", snapshot)
	}
}

func TestOperationalMetricsInstrumentEnrollmentPublicationAndOverride(t *testing.T) {
	server := newPolicyManagementTestServer()
	enrollment := httptest.NewRecorder()
	server.rejectClientEnrollment(enrollment, http.StatusBadRequest, "invalid_app_id", "invalid app_id", "correlation")

	direct := ruleWriteRequest{
		ExpectedRevision: 1, Name: "Direct activation", Action: ruleActionMonitor, Severity: "medium",
		Conditions: ruleConditions{Applications: []string{"chatgpt"}}, SaveAs: "active",
	}
	rejected := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/rules?tenant_id=acme", direct, "metrics-direct-active-0001")
	if rejected.Code != http.StatusPreconditionRequired {
		t.Fatalf("publication status=%d body=%s", rejected.Code, rejected.Body.String())
	}
	override := confirmOverride(t, server, 1, ruleActionMonitor)
	published := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/override?tenant_id=acme", override, "metrics-override-0001")
	if published.Code != http.StatusOK {
		t.Fatalf("override status=%d body=%s", published.Code, published.Body.String())
	}

	snapshot := server.rt.operationalMetrics().snapshot("acme")
	if snapshot.EnrollmentFailures["invalid_app_id"] != 1 ||
		snapshot.PolicyPublicationFailures["precondition"] != 1 || snapshot.OverrideUsage["monitor"] != 1 {
		t.Fatalf("instrumented metrics=%+v", snapshot)
	}
}
