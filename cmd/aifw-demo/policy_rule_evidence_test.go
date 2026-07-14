package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aifw/aifw/internal/controlplane"
)

func TestRuleTelemetryDistinguishesUnavailableFromZero(t *testing.T) {
	server := newMinimalServer(t)
	snapshot := server.loadRuleTelemetry(t.Context(), "tenant-a")
	if snapshot.Available {
		t.Fatal("telemetry without a durable database reported available")
	}
	dto := ruleTelemetryDTO(snapshot, ruleTelemetryValue{})
	if dto.Available || dto.MatchCount != nil || dto.LastMatchAt != nil || dto.EvidenceAvailable || dto.Notice == "" {
		t.Fatalf("unavailable telemetry = %+v", dto)
	}
}

func TestPolicyRuleEvidenceEnforcesTenantScopeBeforeReadingStore(t *testing.T) {
	server := newPolicyManagementTestServer()
	request := httptest.NewRequest(http.MethodGet, "/api/admin/policy/evidence?tenant_id=acme&rule_id=R-EN-PI-001", nil)
	request = request.WithContext(controlplane.WithPrincipal(context.Background(), controlplane.Principal{
		Subject: "viewer@example.com", Roles: []string{"viewer"}, Tenants: []string{"other"},
	}))
	recorder := httptest.NewRecorder()
	server.handleAdminPolicyManagement(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant status = %d, body = %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/admin/policy/evidence?tenant_id=acme&rule_id=R-EN-PI-001", nil)
	request = request.WithContext(controlplane.WithPrincipal(context.Background(), controlplane.Principal{
		Subject: "viewer@example.com", Roles: []string{"viewer"}, Tenants: []string{"acme"},
	}))
	recorder = httptest.NewRecorder()
	server.handleAdminPolicyManagement(recorder, request)
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("tenant-scoped viewer status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}

func TestPolicyRuleEvidenceFailsTruthfullyWithoutDurableStore(t *testing.T) {
	server := newMinimalServer(t)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/admin/policy/evidence?tenant_id=tenant-a&rule_id=R-EN-PI-001", nil)
	server.handlePolicyRuleEvidence(recorder, request, "tenant-a")
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
}
