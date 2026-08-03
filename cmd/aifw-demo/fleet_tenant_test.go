package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fleetRegistrationCapture struct {
	query string
	args  []any
}

func (capture *fleetRegistrationCapture) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	capture.query = query
	capture.args = append([]any(nil), args...)
	return fleetRegistrationResult(1), nil
}

type fleetRegistrationResult int64

func (fleetRegistrationResult) LastInsertId() (int64, error) { return 0, errors.New("unsupported") }
func (result fleetRegistrationResult) RowsAffected() (int64, error) {
	return int64(result), nil
}

func TestFleetStore_SameDeviceIDIsIsolatedByTenant(t *testing.T) {
	store := NewFleetStore()
	now := time.Now()
	store.RegisterDevice(&FleetDevice{
		DeviceID: "shared-device", TenantID: "tenant-a", Hostname: "a-host",
		EnrolledAt: now, LastSeenAt: now,
	})
	store.RegisterDevice(&FleetDevice{
		DeviceID: "shared-device", TenantID: "tenant-b", Hostname: "b-host",
		EnrolledAt: now, LastSeenAt: now,
	})

	if !store.SetDeviceRole("tenant-a", "shared-device", "analyst") {
		t.Fatal("failed to set tenant-a role")
	}
	if got := store.GetDeviceRole("tenant-a", "shared-device"); got != "analyst" {
		t.Fatalf("tenant-a role = %q", got)
	}
	if got := store.GetDeviceRole("tenant-b", "shared-device"); got != "" {
		t.Fatalf("tenant-b inherited tenant-a role %q", got)
	}

	store.SetDeviceVersion("tenant-a", "shared-device", "1.2.3")
	store.RecordUsage(UsageEvent{
		DeviceID: "shared-device", TenantID: "tenant-b", Hostname: "b-new",
		Timestamp: now.Add(time.Minute), InputTokens: 4, OutputTokens: 5,
	})

	a := store.Devices("tenant-a")
	b := store.Devices("tenant-b")
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("device counts: tenant-a=%d tenant-b=%d", len(a), len(b))
	}
	if a[0].Hostname != "a-host" || a[0].Version != "1.2.3" || a[0].TotalRequests != 0 {
		t.Fatalf("tenant-a device was mutated by tenant-b: %+v", a[0])
	}
	if b[0].Hostname != "b-new" || b[0].Version != "" || b[0].TotalRequests != 1 {
		t.Fatalf("tenant-b device mismatch: %+v", b[0])
	}
}

func TestMemoryFleetRegistrationPersistsTrustedEnrollmentVersionWithoutLegacyErase(t *testing.T) {
	store := NewFleetStore()
	now := time.Now()
	device := &FleetDevice{
		DeviceID: "device-version", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "schema-one", Version: "1.0.15", EnrollmentVersion: "1.0.15", EnrolledAt: now, LastSeenAt: now,
	}
	if err := store.RegisterDevice(device); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.15" {
		t.Fatalf("initial registered enrollment version = %q, err=%v", got, err)
	}
	if err := store.RegisterDevice(&FleetDevice{
		DeviceID: "device-version", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "legacy-retry", EnrolledAt: now, LastSeenAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.15" {
		t.Fatalf("empty legacy registration changed trusted enrollment version to %q, err=%v", got, err)
	}
	device.Version = "1.0.16"
	device.EnrollmentVersion = "1.0.16"
	device.Hostname = "schema-one-update"
	if err := store.RegisterDevice(device); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.16" {
		t.Fatalf("updated registered enrollment version = %q, err=%v", got, err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-b", "device-version"); err != nil || got != "" {
		t.Fatalf("cross-tenant enrollment version lookup = %q, err=%v", got, err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "../device-version"); err != nil || got != "" {
		t.Fatalf("invalid device enrollment version lookup = %q, err=%v", got, err)
	}

	if err := store.RecordUsage(UsageEvent{
		DeviceID: "device-version", TenantID: "tenant-a", Version: "9.9.9",
		Timestamp: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "9.9.9" {
		t.Fatalf("telemetry display version = %q, err=%v", got, err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.16" {
		t.Fatalf("telemetry changed trusted enrollment version to %q, err=%v", got, err)
	}
	if revoked, err := store.RevokeDevice(t.Context(), "tenant-a", "device-version"); err != nil || !revoked {
		t.Fatalf("revoke enrollment-version device = %t, %v", revoked, err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "" {
		t.Fatalf("revoked device exposed enrollment version %q, err=%v", got, err)
	}
}

func TestPGFleetRegistrationWritesTrustedEnrollmentVersionWithEmptyPreservation(t *testing.T) {
	capture := &fleetRegistrationCapture{}
	if err := registerFleetDevicePGContext(t.Context(), capture, &FleetDevice{
		DeviceID: "device-version", TenantID: "tenant-a", AppID: "app-a",
		Version: "1.0.16", EnrollmentVersion: "1.0.16",
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if len(capture.args) != 13 || capture.args[11] != "1.0.16" || capture.args[12] != "1.0.16" {
		t.Fatalf("PG registration args = %#v, want display and enrollment versions as $12/$13", capture.args)
	}
	for _, clause := range []string{
		"device_credential_id, version, enrollment_version)",
		"NULLIF($12, '')",
		"NULLIF($13, '')",
		"version = COALESCE(EXCLUDED.version, demo.fleet_devices.version)",
		"enrollment_version = COALESCE(EXCLUDED.enrollment_version, demo.fleet_devices.enrollment_version)",
	} {
		if !strings.Contains(capture.query, clause) {
			t.Fatalf("PG registration query is missing %q:\n%s", clause, capture.query)
		}
	}
}

func TestFleetStore_RevokeDeviceIsTenantScopedAndDurable(t *testing.T) {
	store := NewFleetStore()
	now := time.Now()
	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		if err := store.RegisterDevice(&FleetDevice{
			DeviceID: "shared-device", TenantID: tenantID, AppID: "app-" + tenantID,
			Hostname: tenantID + "-host", EnrolledAt: now, LastSeenAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	revoked, err := store.RevokeDevice(context.Background(), "tenant-a", "shared-device")
	if err != nil || !revoked {
		t.Fatalf("revoke tenant-a device: revoked=%v err=%v", revoked, err)
	}
	if store.HasDevice("tenant-a", "shared-device") {
		t.Fatal("revoked tenant-a device is still active")
	}
	if !store.HasDevice("tenant-b", "shared-device") {
		t.Fatal("tenant-b device was revoked through tenant-a")
	}
	if got := store.Devices("tenant-a"); len(got) != 0 {
		t.Fatalf("revoked device remains in active fleet: %+v", got)
	}
	if got := store.Devices("tenant-b"); len(got) != 1 {
		t.Fatalf("tenant-b active devices = %d, want 1", len(got))
	}

	if err := store.RegisterDevice(&FleetDevice{
		DeviceID: "shared-device", TenantID: "tenant-a", AppID: "app-tenant-a",
		Hostname: "re-enrolled", EnrolledAt: now, LastSeenAt: now,
	}); !errors.Is(err, errDeviceRevoked) {
		t.Fatalf("re-enrollment error = %v, want %v", err, errDeviceRevoked)
	}
	store.RecordUsage(UsageEvent{
		DeviceID: "shared-device", TenantID: "tenant-a", Hostname: "telemetry-revive",
		Timestamp: now.Add(time.Minute), InputTokens: 1,
	})
	if store.HasDevice("tenant-a", "shared-device") {
		t.Fatal("usage telemetry revived revoked device")
	}
	if events := store.RecentActivity("tenant-a", 10); len(events) != 0 {
		t.Fatalf("revoked device telemetry was accepted: %+v", events)
	}
	if store.SetDeviceRole("tenant-a", "shared-device", "admin") {
		t.Fatal("role assignment succeeded for revoked device")
	}
	if again, err := store.RevokeDevice(context.Background(), "tenant-a", "shared-device"); err != nil || again {
		t.Fatalf("second revoke = %v, err=%v; want false, nil", again, err)
	}
}

func TestFleetStoreRecoveryMarkerCannotBeSuppliedByEnrollment(t *testing.T) {
	store := NewFleetStore()
	err := store.RegisterDevice(&FleetDevice{
		DeviceID: "device-recovery-marker", TenantID: "tenant-a", AppID: "app-a",
		DeviceCredentialID: recoveryDeviceCredentialID,
	})
	if err == nil {
		t.Fatal("enrollment accepted the reserved recovery credential marker")
	}
}

func TestAdminActivityReportsEntireProcessBufferAndRetentionBoundary(t *testing.T) {
	store := NewFleetStore()
	for i := 0; i < 600; i++ {
		store.RecordUsage(UsageEvent{
			DeviceID: "device-buffer", TenantID: "tenant-buffer",
			Timestamp: time.Unix(int64(i+1), 0).UTC(), Provider: "provider",
		})
	}
	server := &demoServer{rt: &demoRuntime{fleetStore: store}}
	request := httptest.NewRequest(http.MethodGet, "/api/admin/activity?tenant_id=tenant-buffer&limit=25", nil)
	response := httptest.NewRecorder()
	server.handleAdminActivity(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		AllTotal     int    `json:"all_total"`
		MatchedTotal int    `json:"matched_total"`
		HistoryScope string `json:"history_scope"`
		BufferLimit  int    `json:"buffer_limit"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.AllTotal != 600 || body.MatchedTotal != 600 {
		t.Fatalf("activity totals = %d/%d, want 600/600", body.AllTotal, body.MatchedTotal)
	}
	if body.HistoryScope != "current_gateway_process" || body.BufferLimit != maxFleetEvents {
		t.Fatalf("retention boundary = %q/%d", body.HistoryScope, body.BufferLimit)
	}
}

func TestAdminActivityPreservesAndFiltersClientSource(t *testing.T) {
	store := NewFleetStore()
	if err := store.SeedActivityEvents([]UsageEvent{
		{RequestID: "00000000-0000-4000-8000-000000000001", DeviceID: "windows-device", TenantID: "tenant-source", Source: "windows", Timestamp: time.Unix(1, 0).UTC(), Provider: "Anthropic"},
		{RequestID: "00000000-0000-4000-8000-000000000002", DeviceID: "extension-device", TenantID: "tenant-source", Source: "extension", Timestamp: time.Unix(2, 0).UTC(), Provider: "Anthropic"},
	}); err != nil {
		t.Fatal(err)
	}
	server := &demoServer{rt: &demoRuntime{fleetStore: store}}
	request := httptest.NewRequest(http.MethodGet, "/api/admin/activity?tenant_id=tenant-source&source=windows&limit=25", nil)
	response := httptest.NewRecorder()
	server.handleAdminActivity(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Events  []UsageEvent `json:"events"`
		Filters struct {
			Sources []string `json:"sources"`
		} `json:"filters"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Events) != 1 || body.Events[0].Source != "windows" || body.Events[0].DeviceID != "windows-device" {
		t.Fatalf("filtered source events = %+v", body.Events)
	}
	if len(body.Filters.Sources) != 2 || body.Filters.Sources[0] != "extension" || body.Filters.Sources[1] != "windows" {
		t.Fatalf("source filters = %+v", body.Filters.Sources)
	}
}

func TestAdminActivityExposesSanitizedCaptureHealth(t *testing.T) {
	store := NewFleetStore()
	if err := store.SeedActivityEvents([]UsageEvent{{
		RequestID: "00000000-0000-4000-8000-000000000003", DeviceID: "capture-device",
		TenantID: "tenant-capture", Source: "extension", Timestamp: time.Unix(3, 0).UTC(),
		Provider: "OpenAI", CaptureProtocol: "openai_responses",
		CaptureRequestStatus: "parsed", CaptureResponseStatus: "missing",
	}}); err != nil {
		t.Fatal(err)
	}
	server := &demoServer{rt: &demoRuntime{fleetStore: store}}
	request := httptest.NewRequest(http.MethodGet, "/api/admin/activity?tenant_id=tenant-capture&limit=25", nil)
	response := httptest.NewRecorder()
	server.handleAdminActivity(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Events []UsageEvent `json:"events"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Events) != 1 || body.Events[0].CaptureProtocol != "openai_responses" ||
		body.Events[0].CaptureRequestStatus != "parsed" || body.Events[0].CaptureResponseStatus != "missing" {
		t.Fatalf("activity capture health = %+v", body.Events)
	}
}

func TestActivitySearchMatchesEveryDisplayedRuleEvidenceField(t *testing.T) {
	store := NewFleetStore()
	if err := store.SeedActivityEvents([]UsageEvent{
		{RequestID: "00000000-0000-4000-8000-000000000011", DeviceID: "device-a", TenantID: "tenant-search", Timestamp: time.Unix(1, 0).UTC(), Detection: "managed_rule_exact"},
		{RequestID: "00000000-0000-4000-8000-000000000012", DeviceID: "device-b", TenantID: "tenant-search", Timestamp: time.Unix(2, 0).UTC(), MatchedRules: []string{"custom_rule_exact"}},
		{RequestID: "00000000-0000-4000-8000-000000000013", DeviceID: "device-c", TenantID: "tenant-search", Timestamp: time.Unix(3, 0).UTC(), RuleOutcomes: []runtimeRuleOutcome{{RuleID: "structured_rule_exact", Outcome: "block"}}},
	}); err != nil {
		t.Fatal(err)
	}
	for query, requestID := range map[string]string{
		"managed_rule_exact":    "00000000-0000-4000-8000-000000000011",
		"custom_rule_exact":     "00000000-0000-4000-8000-000000000012",
		"structured_rule_exact": "00000000-0000-4000-8000-000000000013",
	} {
		events, total := store.RecentActivityFiltered("tenant-search", 25, 0, "", "", "", "", "", "", "", query)
		if total != 1 || len(events) != 1 || events[0].RequestID != requestID {
			t.Fatalf("search %q = total %d events %+v, want request %s", query, total, events, requestID)
		}
	}
}

func TestPGFleetErrorsAreNotPresentedAsEmptyOrMissingState(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://unused")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store := NewPGFleetStore(db)
	ctx := context.Background()
	if _, err := store.DevicesContext(ctx, "tenant-a"); err == nil {
		t.Fatal("closed database was presented as an empty device list")
	}
	if _, err := store.HasDeviceContext(ctx, "tenant-a", "device-123"); err == nil {
		t.Fatal("closed database was presented as a missing device")
	}
	if _, err := store.GetDeviceRoleContext(ctx, "tenant-a", "device-123"); err == nil {
		t.Fatal("closed database was presented as an unassigned role")
	}
	if _, err := store.GetDeviceVersionContext(ctx, "tenant-a", "device-123"); err == nil {
		t.Fatal("closed database was presented as an unknown device version")
	}
	if _, err := store.GetDeviceEnrollmentVersionContext(ctx, "tenant-a", "device-123"); err == nil {
		t.Fatal("closed database was presented as unknown enrollment provenance")
	}
	if _, err := store.SetDeviceRoleContext(ctx, "tenant-a", "device-123", "engineering"); err == nil {
		t.Fatal("closed database role mutation was presented as not found")
	}

	server := &demoServer{rt: &demoRuntime{
		fleetStore: store,
		roleMgr:    &roleManager{roles: defaultTenantRoles()},
		logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}
	request := httptest.NewRequest(http.MethodGet, "/api/admin/devices?tenant_id=tenant-a", nil)
	response := httptest.NewRecorder()
	server.handleAdminDevices(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("device list status = %d, want 503: %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPut, "/api/admin/device-role", strings.NewReader(
		`{"tenant_id":"tenant-a","device_id":"device-123","role":"engineering"}`,
	))
	response = httptest.NewRecorder()
	server.handleAdminDeviceRole(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("device role status = %d, want 503: %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/admin/activity?tenant_id=tenant-a", nil)
	response = httptest.NewRecorder()
	server.handleAdminActivity(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("activity status = %d, want 503: %s", response.Code, response.Body.String())
	}
}
