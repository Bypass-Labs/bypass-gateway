package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

type sensorAuditStore struct {
	mu      sync.Mutex
	records []audit.Record
	heads   map[string][]byte
}

func newSensorAuditStore() *sensorAuditStore {
	return &sensorAuditStore{heads: make(map[string][]byte)}
}

func (s *sensorAuditStore) InsertBatch(_ context.Context, records []audit.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, record := range records {
		s.records = append(s.records, record)
		s.heads[record.Tenant] = append([]byte(nil), record.ThisHash...)
	}
	return nil
}

func (s *sensorAuditStore) LastHash(_ context.Context, tenant string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.heads[tenant]...), nil
}

func (s *sensorAuditStore) captured() []audit.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Record(nil), s.records...)
}

func newSensorEventsTestServer(t *testing.T, withWriter bool) (*demoServer, *audit.Writer, *sensorAuditStore, string) {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	const (
		tenantID = "sensor-tenant"
		deviceID = "device-123"
	)
	token, err := signer.SignDevice(deviceSubject(tenantID, deviceID), tenantID, []string{"device"}, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	store := newSensorAuditStore()
	fleetStore := NewFleetStore()
	now := time.Now().UTC()
	if err := fleetStore.RegisterDevice(&FleetDevice{
		DeviceID:   deviceID,
		TenantID:   tenantID,
		EnrolledAt: now,
		LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	runtime := &demoRuntime{
		orgSigner:    signer,
		auditHMACKey: bytes.Repeat([]byte{0x4a}, 32),
		fleetStore:   fleetStore,
		policyStore:  NewPolicyLifecycleStore(),
		toolsStore:   NewToolsStore(),
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	var writer *audit.Writer
	if withWriter {
		writer = audit.NewWriter(store, audit.WriterConfig{
			FlushInterval: time.Millisecond,
			FlushSize:     1,
			BufferSize:    8,
			Logger:        runtime.logger,
		})
		writer.Start()
		runtime.auditWriter = writer
		t.Cleanup(func() { _ = writer.Stop() })
	}
	return &demoServer{rt: runtime}, writer, store, token
}

func sensorPolicyEvidence(t *testing.T, server *demoServer, domain string) sensorEvent {
	t.Helper()
	snapshot, err := server.rt.policyStore.Snapshot(t.Context(), "sensor-tenant")
	if err != nil {
		t.Fatal(err)
	}
	tools, err := server.policyTools(t.Context(), "sensor-tenant")
	if err != nil {
		t.Fatal(err)
	}
	applications, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(applications.Services)
	hash := sha256.Sum256(raw)
	applications.Version = snapshot.Version + ".apps_" + hex.EncodeToString(hash[:6])
	decision, err := applicationpolicy.Evaluate(applications, domain)
	if err != nil {
		t.Fatal(err)
	}
	bundleVersion := "sb_0123456789abcdef0123456789abcdef"
	proof, err := issueEvidenceProof(
		server.rt.orgSigner,
		"sensor-tenant",
		"device-123",
		evidenceSurfaceSB,
		snapshot.Version,
		bundleVersion,
	)
	if err != nil {
		t.Fatal(err)
	}
	return sensorEvent{
		ID: uuid.NewString(), Type: "block", Domain: domain,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Tenant: "sensor-tenant",
		DeviceID: "device-123", Verdict: "block", RuleIDs: []string{"R-EN-PE-001"},
		PolicyVersion: snapshot.Version, BundleVersion: bundleVersion, EvidenceProof: &proof,
		ApplicationPolicyVersion: applications.Version, ApplicationID: decision.ServiceID,
		ApplicationIntent: decision.Intent, ApplicationDisposition: decision.Disposition,
		ApplicationReason: decision.ReasonCode,
		RuleOutcomes: []runtimeRuleOutcome{{
			RuleID: "R-EN-PE-001", RuleVersion: builtin.MustLoad().Version,
			ConfiguredAction: ruleActionBlock, EffectiveAction: ruleActionBlock,
			Outcome: string(ruleActionBlock), OverrideApplied: false,
		}},
	}
}

func TestSensorPolicyEvidenceRejectsExtraRuleIDWithoutOutcome(t *testing.T) {
	server, _, _, _ := newSensorEventsTestServer(t, false)
	event := sensorPolicyEvidence(t, server, "claude.ai")
	event.RuleIDs = append(event.RuleIDs, "forged-extra-rule")
	if _, _, err := normalizeSensorEvent(event, "sensor-tenant", "device-123"); err == nil ||
		!strings.Contains(err.Error(), "exactly match") {
		t.Fatalf("extra rule ID error = %v", err)
	}
}

func TestFleetStoreRejectsUntrustedStructuredRuleEvidence(t *testing.T) {
	store := NewFleetStore()
	err := store.RecordUsage(UsageEvent{
		RequestID: "de305d54-75b4-431b-adb2-eb6b9e546014",
		DeviceID:  "device-123",
		TenantID:  "sensor-tenant",
		Timestamp: time.Now().UTC(),
		Provider:  "ChatGPT",
		RuleOutcomes: []runtimeRuleOutcome{{
			RuleID: "rule-1", RuleVersion: "1", ConfiguredAction: ruleActionMonitor,
			EffectiveAction: ruleActionMonitor, Outcome: string(ruleActionMonitor),
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("untrusted structured evidence error = %v", err)
	}
}

func TestSensorEventsAcceptsVersionBoundPolicyEvidenceAndRejectsTampering(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	valid := sensorPolicyEvidence(t, server, "claude.ai")
	tampered := sensorPolicyEvidence(t, server, "chatgpt.com")
	tampered.ApplicationID = "claude"

	response := postSensorEvents(t, server, token, []sensorEvent{valid, tampered})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	if accepted, rejected := sensorEventResult(t, response); accepted != 1 || rejected != 1 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/1", accepted, rejected)
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	records := store.captured()
	if len(records) != 1 || records[0].PolicyVersion != valid.PolicyVersion ||
		records[0].CatalogVersion != valid.BundleVersion || records[0].VerdictReasonCode != valid.ApplicationReason {
		t.Fatalf("version-bound sensor audit evidence = %+v", records)
	}
	activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10)
	if len(activity) != 1 || activity[0].Source != "extension" || activity[0].EvidenceTrust != "client_reported_policy_verified" ||
		len(activity[0].RuleOutcomes) != 1 {
		t.Fatalf("fleet policy evidence = %+v", activity)
	}
}

func postSensorEvents(t *testing.T, server *demoServer, token string, events []sensorEvent) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(sensorEventsReq{Events: events})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/sensor/events", bytes.NewReader(body))
	request.RemoteAddr = "203.0.113.8:4321"
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	server.handleSensorEvents(response, request)
	return response
}

func sensorEventResult(t *testing.T, response *httptest.ResponseRecorder) (int, int) {
	t.Helper()
	var result struct {
		Accepted int `json:"accepted"`
		Rejected int `json:"rejected"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result.Accepted, result.Rejected
}

func validSensorInput() sensorEvent {
	return sensorEvent{
		ID:        uuid.NewString(),
		Type:      "allow",
		Domain:    "claude.ai",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Tenant:    "sensor-tenant",
		DeviceID:  "device-123",
		Verdict:   "allow",
		RuleIDs:   []string{"R-EN-PI-001"},
	}
}

func TestSensorEventsPersistsValidDeviceBoundAuditRecord(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	eventID := uuid.New().String()
	eventTime := time.Date(2026, time.July, 10, 12, 34, 56, 123456000, time.UTC)
	beforeRequest := time.Now().UTC()
	response := postSensorEvents(t, server, token, []sensorEvent{{
		ID:        eventID,
		Type:      "block",
		Domain:    "chatgpt.com",
		Timestamp: eventTime.Format(time.RFC3339Nano),
		Tenant:    "sensor-tenant",
		DeviceID:  "device-123",
		Verdict:   "block",
		RuleIDs:   []string{"secret-detection"},
	}})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}

	records := store.captured()
	if len(records) != 1 {
		t.Fatalf("persisted records = %d, want 1", len(records))
	}
	record := records[0]
	if record.ID != eventID || record.Tenant != "sensor-tenant" || record.Verdict != "observe" {
		t.Fatalf("unexpected audit record: %+v", record)
	}
	if record.DetectionVerdict != "unverified" || record.VerdictSource != "sensor_unverified" ||
		record.VerdictReasonCode != "client_reported_block" {
		t.Fatalf("sensor trust labels = %q/%q/%q", record.DetectionVerdict, record.VerdictSource, record.VerdictReasonCode)
	}
	if record.Ts.Before(beforeRequest) || record.Ts.After(time.Now().UTC()) {
		t.Fatalf("audit timestamp = %s, want server ingestion time after %s", record.Ts, beforeRequest)
	}
	if len(record.IdentityHMAC) != 32 || len(record.SourceIPHMAC) != 32 {
		t.Fatalf("pseudonym lengths = %d/%d, want 32/32", len(record.IdentityHMAC), len(record.SourceIPHMAC))
	}
	if record.PolicyVersion != "sensor-v1" || record.CatalogVersion != "sensor-v1" {
		t.Fatalf("sensor versions = %q/%q", record.PolicyVersion, record.CatalogVersion)
	}
	activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10)
	if len(activity) != 1 {
		t.Fatalf("fleet activity = %d, want 1", len(activity))
	}
	if activity[0].RequestID != eventID || activity[0].Verdict != "block" || activity[0].Source != "extension" {
		t.Fatalf("fleet request/verdict/source = %q/%q/%q, want %q/block/extension", activity[0].RequestID, activity[0].Verdict, activity[0].Source, eventID)
	}
}

func TestNormalizeSensorEventCanonicalizesFields(t *testing.T) {
	eventID := uuid.NewString()
	ev, reportedVerdict, err := normalizeSensorEvent(sensorEvent{
		ID:        "  " + strings.ToUpper(eventID) + "  ",
		Type:      " BLOCK ",
		Domain:    " ChatGPT.COM. ",
		Timestamp: " 2026-07-10T14:34:56+02:00 ",
		Tenant:    " SENSOR-TENANT ",
		DeviceID:  " device-123 ",
		UserEmail: " USER@Example.COM ",
		Role:      "  finance   analyst ",
		RuleIDs:   []string{" R-EN-PI-001 ", "verdict   check unavailable"},
		Verdict:   " BLOCK ",
		Model:     "  gpt-4o   mini ",
	}, "sensor-tenant", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	if ev.ID != eventID || ev.Type != "block" || ev.Verdict != "block" || reportedVerdict != "block" {
		t.Fatalf("canonical id/type/verdict = %q/%q/%q reported=%q", ev.ID, ev.Type, ev.Verdict, reportedVerdict)
	}
	if ev.Domain != "chatgpt.com" || ev.Timestamp != "2026-07-10T12:34:56Z" {
		t.Fatalf("canonical domain/timestamp = %q/%q", ev.Domain, ev.Timestamp)
	}
	if ev.Tenant != "sensor-tenant" || ev.DeviceID != "device-123" || ev.UserEmail != "user@example.com" {
		t.Fatalf("canonical tenant/device/email = %q/%q/%q", ev.Tenant, ev.DeviceID, ev.UserEmail)
	}
	if ev.Role != "finance analyst" || ev.Model != "gpt-4o mini" {
		t.Fatalf("canonical role/model = %q/%q", ev.Role, ev.Model)
	}
	if got, want := strings.Join(ev.RuleIDs, "|"), "R-EN-PI-001|verdict check unavailable"; got != want {
		t.Fatalf("canonical rules = %q, want %q", got, want)
	}
}

func TestNormalizeSensorEventRejectsInvalidFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*sensorEvent)
	}{
		{name: "domain URL", mutate: func(ev *sensorEvent) { ev.Domain = "https://chatgpt.com/path" }},
		{name: "domain IP", mutate: func(ev *sensorEvent) { ev.Domain = "192.0.2.1" }},
		{name: "domain without suffix", mutate: func(ev *sensorEvent) { ev.Domain = "localhost" }},
		{name: "model cap", mutate: func(ev *sensorEvent) { ev.Model = strings.Repeat("m", maxSensorModelRunes+1) }},
		{name: "model control", mutate: func(ev *sensorEvent) { ev.Model = "gpt\n4o" }},
		{name: "role cap", mutate: func(ev *sensorEvent) { ev.Role = strings.Repeat("r", maxSensorRoleRunes+1) }},
		{name: "role control", mutate: func(ev *sensorEvent) { ev.Role = "finance\tanalyst" }},
		{name: "rule count cap", mutate: func(ev *sensorEvent) {
			ev.RuleIDs = make([]string, maxSensorRuleIDs+1)
			for i := range ev.RuleIDs {
				ev.RuleIDs[i] = fmt.Sprintf("R-%d", i)
			}
		}},
		{name: "rule id cap", mutate: func(ev *sensorEvent) { ev.RuleIDs = []string{strings.Repeat("r", maxSensorRuleIDRunes+1)} }},
		{name: "empty rule id", mutate: func(ev *sensorEvent) { ev.RuleIDs = []string{"  "} }},
		{name: "duplicate rule id", mutate: func(ev *sensorEvent) { ev.RuleIDs = []string{"R-1", " R-1 "} }},
		{name: "tenant missing", mutate: func(ev *sensorEvent) { ev.Tenant = "" }},
		{name: "tenant cap", mutate: func(ev *sensorEvent) { ev.Tenant = strings.Repeat("t", 129) }},
		{name: "tenant whitespace", mutate: func(ev *sensorEvent) { ev.Tenant = "sensor tenant" }},
		{name: "tenant mismatch", mutate: func(ev *sensorEvent) { ev.Tenant = "other-tenant" }},
		{name: "device missing", mutate: func(ev *sensorEvent) { ev.DeviceID = "" }},
		{name: "device cap", mutate: func(ev *sensorEvent) { ev.DeviceID = strings.Repeat("d", 129) }},
		{name: "device mismatch", mutate: func(ev *sensorEvent) { ev.DeviceID = "device-456" }},
		{name: "timestamp cap", mutate: func(ev *sensorEvent) { ev.Timestamp = strings.Repeat("2", maxSensorTimestampBytes+1) }},
		{name: "timestamp syntax", mutate: func(ev *sensorEvent) { ev.Timestamp = "yesterday" }},
		{name: "event id cap", mutate: func(ev *sensorEvent) { ev.ID = strings.Repeat("a", maxSensorEventIDBytes+1) }},
		{name: "event id syntax", mutate: func(ev *sensorEvent) { ev.ID = "not-a-uuid" }},
		{name: "email cap", mutate: func(ev *sensorEvent) { ev.UserEmail = strings.Repeat("a", maxSensorEmailRunes+1) + "@example.com" }},
		{name: "email syntax", mutate: func(ev *sensorEvent) { ev.UserEmail = "not-an-email" }},
		{name: "event type", mutate: func(ev *sensorEvent) { ev.Type = "delete" }},
		{name: "verdict mismatch", mutate: func(ev *sensorEvent) { ev.Type, ev.Verdict = "block", "allow" }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ev := validSensorInput()
			test.mutate(&ev)
			if _, _, err := normalizeSensorEvent(ev, "sensor-tenant", "device-123"); err == nil {
				t.Fatal("normalizeSensorEvent accepted invalid input")
			}
		})
	}
}

func TestSensorEventsPartialBatchPersistsOnlyValidRecords(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	stableID := uuid.NewString()
	invalidFirst := validSensorInput()
	invalidFirst.ID = stableID
	invalidFirst.Domain = "https://claude.ai/path"
	validSameID := validSensorInput()
	validSameID.ID = stableID
	validSameID.Type = "block"
	validSameID.Verdict = "block"
	invalidRole := validSensorInput()
	invalidRole.Role = strings.Repeat("r", maxSensorRoleRunes+1)
	validDiscovery := validSensorInput()
	validDiscovery.ID = uuid.NewString()
	validDiscovery.Type = "discovery"

	response := postSensorEvents(t, server, token, []sensorEvent{invalidFirst, validSameID, invalidRole, validDiscovery})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if accepted, rejected := sensorEventResult(t, response); accepted != 2 || rejected != 2 {
		t.Fatalf("accepted/rejected = %d/%d, want 2/2", accepted, rejected)
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	records := store.captured()
	if len(records) != 2 {
		t.Fatalf("persisted records = %d, want 2", len(records))
	}
	if records[0].ID != stableID || records[0].Verdict != "observe" || records[0].DetectionVerdict != "unverified" {
		t.Fatalf("first durable record = %+v", records[0])
	}
	activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10)
	if len(activity) != 1 || activity[0].RequestID != stableID || activity[0].Verdict != "block" {
		t.Fatalf("fleet activity = %+v, want one reported block for %s", activity, stableID)
	}
}

func TestSensorEventsRejectsDuplicateStableIDsBeforeEnqueue(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	eventID := uuid.NewString()
	first := validSensorInput()
	first.ID = eventID
	second := validSensorInput()
	second.ID = strings.ToUpper(eventID)
	second.Domain = "chatgpt.com"

	response := postSensorEvents(t, server, token, []sensorEvent{first, second})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if accepted, rejected := sensorEventResult(t, response); accepted != 1 || rejected != 1 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/1", accepted, rejected)
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	records := store.captured()
	if len(records) != 1 || records[0].ID != eventID {
		t.Fatalf("persisted records = %+v, want one canonical id %s", records, eventID)
	}
	activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10)
	if len(activity) != 1 || activity[0].RequestID != eventID {
		t.Fatalf("fleet activity = %+v, want one event for %s", activity, eventID)
	}
}

func TestSensorEventsAllInvalidBatchReportsNoAcceptedRecords(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	badDomain := validSensorInput()
	badDomain.Domain = "localhost"
	badRules := validSensorInput()
	badRules.RuleIDs = make([]string, maxSensorRuleIDs+1)
	badTimestamp := validSensorInput()
	badTimestamp.Timestamp = "not-a-time"

	response := postSensorEvents(t, server, token, []sensorEvent{badDomain, badRules, badTimestamp})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if accepted, rejected := sensorEventResult(t, response); accepted != 0 || rejected != 3 {
		t.Fatalf("accepted/rejected = %d/%d, want 0/3", accepted, rejected)
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := len(store.captured()); got != 0 {
		t.Fatalf("persisted records = %d, want 0", got)
	}
	if activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10); len(activity) != 0 {
		t.Fatalf("fleet activity = %+v, want none", activity)
	}
}

func TestSensorEventsRejectsCrossDeviceEvent(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	response := postSensorEvents(t, server, token, []sensorEvent{{
		ID:        uuid.New().String(),
		Type:      "allow",
		Domain:    "claude.ai",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Tenant:    "sensor-tenant",
		DeviceID:  "device-other",
		Verdict:   "allow",
	}})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var result struct {
		Accepted int `json:"accepted"`
		Rejected int `json:"rejected"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.Accepted != 0 || result.Rejected != 1 {
		t.Fatalf("result = %+v, want accepted=0 rejected=1", result)
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := len(store.captured()); got != 0 {
		t.Fatalf("persisted records = %d, want 0", got)
	}
}

func TestSensorEventsFailsClosedWhenAuditPersistenceUnavailable(t *testing.T) {
	server, _, _, token := newSensorEventsTestServer(t, false)
	response := postSensorEvents(t, server, token, []sensorEvent{{
		ID:        uuid.New().String(),
		Type:      "discovery",
		Domain:    "gemini.google.com",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Tenant:    "sensor-tenant",
		DeviceID:  "device-123",
		Verdict:   "allow",
	}})
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", response.Code, response.Body.String())
	}
}

func TestSensorEventsRejectsRevokedDeviceAccessToken(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	revoked, err := server.rt.fleetStore.RevokeDevice(t.Context(), "sensor-tenant", "device-123")
	if err != nil || !revoked {
		t.Fatalf("revoke device = %v, %v", revoked, err)
	}
	response := postSensorEvents(t, server, token, []sensorEvent{{
		ID:        uuid.New().String(),
		Type:      "allow",
		Domain:    "claude.ai",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		Tenant:    "sensor-tenant",
		DeviceID:  "device-123",
		Verdict:   "allow",
	}})
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401: %s", response.Code, response.Body.String())
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	if got := len(store.captured()); got != 0 {
		t.Fatalf("persisted records = %d, want 0", got)
	}
}
