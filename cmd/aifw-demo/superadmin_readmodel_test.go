package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func performSuperAdminRead(t *testing.T, srv *demoServer, cookie *http.Cookie, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = "127.0.0.1"
	req.RemoteAddr = "127.0.0.1:41000"
	req.AddCookie(cookie)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	return res
}

func TestSuperAdminPortfolioShowsFunnelFeaturesCostCoverageAndNoAppIDs(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	if err := srv.rt.orgRegistry.UpdatePolicyRoles(context.Background(), "tenant-a", defaultTenantRoles()); err != nil {
		t.Fatal(err)
	}
	for _, event := range []UsageEvent{
		{RequestID: "request-portfolio-1", TenantID: "tenant-a", DeviceID: "device-123",
			Source: "windows", Timestamp: now.Add(-time.Hour), Version: "1.0.239",
			Provider: "Anthropic", Model: "claude-sonnet-test", InputTokens: 1_000_000, OutputTokens: 1_000_000},
		{RequestID: "request-portfolio-2", TenantID: "tenant-a", DeviceID: "device-123",
			Source: "  ", Timestamp: now.Add(-30 * time.Minute), Version: "1.0.239",
			Provider: "OpenAI", Model: "gpt-test", InputTokens: 500_000, OutputTokens: 500_000},
	} {
		if err := srv.rt.fleetStore.RecordUsage(event); err != nil {
			t.Fatal(err)
		}
	}
	cookie, _ := loginSuperAdminForTest(t, srv, false)
	res := performSuperAdminRead(t, srv, cookie, "/api/super-admin/overview")
	if res.Code != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", res.Code, res.Body.String())
	}
	if strings.Contains(res.Body.String(), "app-tenant-a") || strings.Contains(res.Body.String(), `"app_id"`) {
		t.Fatalf("overview exposed an enrollment App ID: %s", res.Body.String())
	}
	var portfolio superAdminPortfolio
	if err := json.Unmarshal(res.Body.Bytes(), &portfolio); err != nil {
		t.Fatal(err)
	}
	if len(portfolio.Tenants) != 1 || portfolio.Summary.ActiveTenants != 1 ||
		len(portfolio.Funnel) != 5 || portfolio.Funnel[4].Count != 1 {
		t.Fatalf("portfolio shape = %+v", portfolio)
	}
	tenant := portfolio.Tenants[0]
	if tenant.FunnelStage != "recent" || tenant.Features.ActivitySources["windows"] != 1 ||
		tenant.Features.ActivitySources["unknown"] != 1 ||
		tenant.ActivityEvents != 2 || tenant.Cost.EstimatedUSD != 23 ||
		tenant.Cost.CoverageStatus != "complete" {
		t.Fatalf("tenant summary = %+v", tenant)
	}
	if len(tenant.CostBreakdown) != 2 ||
		tenant.CostBreakdown[0].Provider != "Anthropic" ||
		tenant.CostBreakdown[0].EstimatedUSD != 18 ||
		tenant.CostBreakdown[1].Provider != "OpenAI" ||
		tenant.CostBreakdown[1].EstimatedUSD != 5 ||
		tenant.CostBreakdown[0].CoverageStatus != "complete" {
		t.Fatalf("cost breakdown = %+v", tenant.CostBreakdown)
	}
	if tenant.FunnelEvidence.CohortDenominator != 1 ||
		tenant.FunnelEvidence.FirstActivityAt == nil ||
		tenant.FunnelEvidence.LastActivityAt == nil ||
		tenant.FunnelEvidence.FirstEnrolledAt == nil ||
		tenant.FunnelEvidence.PolicyTimestampStatus != "unavailable_in_memory_mode" ||
		tenant.DeviceLastSeenAt == nil ||
		!tenant.LastActivityAt.Equal(now.Add(-30*time.Minute)) {
		t.Fatalf("funnel/activity evidence = %+v device_last_seen=%v", tenant.FunnelEvidence, tenant.DeviceLastSeenAt)
	}
	if portfolio.ReadModel.ActivityRetentionCap != maxFleetEvents ||
		portfolio.ReadModel.SummaryScope != "global unfiltered dynamic-tenant portfolio" ||
		portfolio.FilteredTenantCount != 1 {
		t.Fatalf("read-model metadata = %+v filtered=%d", portfolio.ReadModel, portfolio.FilteredTenantCount)
	}
	detail := performSuperAdminRead(t, srv, cookie, "/api/super-admin/tenants/tenant-a")
	if detail.Code != http.StatusOK || strings.Contains(detail.Body.String(), "app-tenant-a") ||
		strings.Contains(detail.Body.String(), `"app_id"`) {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
}

func TestSuperAdminTenantWithoutPolicyCannotBeHealthy(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	if err := srv.rt.fleetStore.RecordUsage(UsageEvent{
		RequestID: "request-no-policy", TenantID: "tenant-a", DeviceID: "device-no-policy",
		Source: "linux", Timestamp: now.Add(-time.Hour), Provider: "OpenAI", Model: "gpt-test",
		InputTokens: 100, OutputTokens: 100,
	}); err != nil {
		t.Fatal(err)
	}

	portfolio, err := srv.superAdmin.buildPortfolio(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(portfolio.Tenants) != 1 || portfolio.Tenants[0].Risk != "setup" ||
		!strings.Contains(portfolio.Tenants[0].RiskReason, "no tenant policy") ||
		portfolio.Tenants[0].FunnelStage != "enrolled" {
		t.Fatalf("tenant without policy = %+v", portfolio.Tenants)
	}
}

func TestSuperAdminStaleRiskUsesActivityNotFreshDeviceHeartbeat(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	if err := srv.rt.orgRegistry.UpdatePolicyRoles(context.Background(), "tenant-a", defaultTenantRoles()); err != nil {
		t.Fatal(err)
	}
	oldActivity := now.Add(-31 * 24 * time.Hour)
	if err := srv.rt.fleetStore.RecordUsage(UsageEvent{
		RequestID: "request-stale-activity", TenantID: "tenant-a", DeviceID: "device-stale",
		Source: "windows", Timestamp: oldActivity, Provider: "OpenAI", Model: "gpt-test",
		InputTokens: 100, OutputTokens: 100,
	}); err != nil {
		t.Fatal(err)
	}
	srv.rt.fleetStore.mu.Lock()
	srv.rt.fleetStore.devices[fleetDeviceKey("tenant-a", "device-stale")].LastSeenAt = now
	srv.rt.fleetStore.mu.Unlock()

	portfolio, err := srv.superAdmin.buildPortfolio(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	tenant := portfolio.Tenants[0]
	if tenant.Risk != "stale" || tenant.FunnelStage != "first_activity" ||
		tenant.DeviceLastSeenAt == nil || !tenant.DeviceLastSeenAt.Equal(now) ||
		tenant.LastActivityAt == nil || !tenant.LastActivityAt.Equal(oldActivity) {
		t.Fatalf("stale activity/fresh heartbeat tenant = %+v", tenant)
	}
}

func TestSuperAdminPortfolioSeparatesDeletionPendingRecoveryQueue(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	if _, err := srv.rt.orgRegistry.scheduleDeleteMemory(
		context.Background(), "tenant-a", "deleted-app-a", 1, now,
		now.Add(30*24*time.Hour), bytes.Repeat([]byte{0x51}, 32),
		"Customer requested recovery hold",
	); err != nil {
		t.Fatal(err)
	}
	cookie, _ := loginSuperAdminForTest(t, srv, false)
	res := performSuperAdminRead(t, srv, cookie, "/api/super-admin/overview")
	if res.Code != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", res.Code, res.Body.String())
	}
	var portfolio superAdminPortfolio
	if err := json.Unmarshal(res.Body.Bytes(), &portfolio); err != nil {
		t.Fatal(err)
	}
	if len(portfolio.Tenants) != 0 || len(portfolio.RecoveryQueue) != 1 ||
		portfolio.RecoveryQueue[0].Risk != "recovery" || portfolio.PermanentPurge.Supported {
		t.Fatalf("recovery portfolio = %+v", portfolio)
	}
	if strings.Contains(res.Body.String(), "deleted-app-a") || strings.Contains(res.Body.String(), `"app_id"`) {
		t.Fatalf("recovery queue exposed tombstone App ID: %s", res.Body.String())
	}
}
