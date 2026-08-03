package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/policy"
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

func TestSensorBundlePublishesCompleteUnlockedPackWithRoleExclusionsDisabled(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		org.TenantID: {{
			Name: "engineering",
			Perms: policy.Permissions{
				ExcludedRules:      []string{"R-EN-PE-001"},
				ExcludedCategories: []string{"PI"},
			},
		}},
	}}
	registerTokenTestDevice(t, server, org, "device-123")
	if !server.rt.fleetStore.SetDeviceRole(org.TenantID, "device-123", "engineering") {
		t.Fatal("failed to assign sensor role")
	}
	token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id="+org.AppID, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	server.handleSensorBundle(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope sensorBundleResp
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.SignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	var payload sensorBundlePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	ruleSet := builtin.MustLoad()
	if want := len(ruleSet.Rules) + len(ruleSet.Combos); len(payload.ManagedRules) != want {
		t.Fatalf("managed controls=%d, want complete pack of %d", len(payload.ManagedRules), want)
	}
	controls := make(map[string]clientManagedRuleDTO, len(payload.ManagedRules))
	for _, control := range payload.ManagedRules {
		controls[control.ID] = control
		if control.OverrideLocked {
			t.Errorf("managed control %s retained retired override lock", control.ID)
		}
	}
	for _, id := range []string{"R-EN-PI-001", "R-EN-PE-001"} {
		if control, ok := controls[id]; !ok || control.Status != ruleStatusDisabled {
			t.Errorf("excluded sensor control %s = %+v, present=%v; want disabled", id, control, ok)
		}
	}
	if control := controls["R-EN-OM-001"]; control.Status != ruleStatusActive {
		t.Errorf("unexcluded sensor control = %+v, want active", control)
	}
	for _, rule := range payload.CompiledRules.Regex {
		if rule.Action != "flag" {
			t.Errorf("compiled detector %s action=%q, want flag-only signed matcher", rule.ID, rule.Action)
		}
	}
	for _, rule := range payload.CompiledRules.Combos {
		if rule.Action != "flag" {
			t.Errorf("compiled combo %s action=%q, want flag-only signed matcher", rule.ID, rule.Action)
		}
	}
}

func TestSensorBundleDoesNotApplyRoleExclusionsWithoutAssignment(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		org.TenantID: {{
			Name: "engineering",
			Perms: policy.Permissions{
				ExcludedRules:      []string{"R-EN-PE-001"},
				ExcludedCategories: []string{"PI"},
			},
		}},
	}}
	registerTokenTestDevice(t, server, org, "device-unassigned")
	token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"user"}, "device-unassigned")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id="+org.AppID, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	server.handleSensorBundle(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope sensorBundleResp
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.SignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	var payload sensorBundlePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.AssignedRole != "" || len(payload.Roles) != 0 {
		t.Fatalf("unassigned browser inherited role state: assigned=%q roles=%+v", payload.AssignedRole, payload.Roles)
	}
	for _, control := range payload.ManagedRules {
		if (control.ID == "R-EN-PE-001" || control.ID == "R-EN-PI-001") && control.Status != ruleStatusActive {
			t.Fatalf("unassigned browser inherited role exclusion for %s: %+v", control.ID, control)
		}
	}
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
		Host: domain, Path: "/extension-e2e/profile/custom-block", StatusCode: http.StatusForbidden,
		Version:       "0.2.0",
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
	if len(activity) != 1 || activity[0].EvidenceTrust != "client_reported_policy_verified" ||
		activity[0].Source != "extension" ||
		activity[0].Version != valid.Version || activity[0].Host != valid.Host ||
		activity[0].Path != valid.Path || activity[0].StatusCode != http.StatusForbidden ||
		activity[0].Detection != "extension_pre_request_block" ||
		activity[0].ApplicationPolicyVersion != valid.ApplicationPolicyVersion ||
		activity[0].ApplicationID != valid.ApplicationID ||
		activity[0].ApplicationIntent != valid.ApplicationIntent ||
		activity[0].ApplicationDisposition != valid.ApplicationDisposition ||
		activity[0].ApplicationReason != valid.ApplicationReason ||
		len(activity[0].MatchedRules) != 2 ||
		activity[0].MatchedRules[0] != applicationPolicyMatchedRuleID ||
		activity[0].MatchedRules[1] != valid.RuleIDs[0] ||
		len(activity[0].RuleOutcomes) != 1 {
		t.Fatalf("fleet policy evidence = %+v", activity)
	}
}

func TestVerifiedSensorActivityMatchedRulesDerivesApplicationObservation(t *testing.T) {
	tests := []struct {
		name        string
		disposition applicationpolicy.Disposition
		rules       []string
		want        []string
	}{
		{
			name:        "custom block under monitored application",
			disposition: applicationpolicy.DispositionMonitor,
			rules:       []string{applicationPolicyMatchedRuleID, "custom-block"},
			want:        []string{applicationPolicyMatchedRuleID, "custom-block"},
		},
		{
			name:        "application policy only block",
			disposition: applicationpolicy.DispositionBlock,
			want:        []string{applicationPolicyMatchedRuleID},
		},
		{
			name:        "custom block under allowed application",
			disposition: applicationpolicy.DispositionAllow,
			rules:       []string{applicationPolicyMatchedRuleID, "custom-block"},
			want:        []string{"custom-block"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := sensorEvent{
				PolicyVersion: "policy-v1", ApplicationDisposition: test.disposition,
				RuleIDs: test.rules,
			}
			if got := verifiedSensorActivityMatchedRules(event); !slices.Equal(got, test.want) {
				t.Fatalf("matched rules = %v, want %v", got, test.want)
			}
		})
	}
}

func TestNormalizeSensorBlockActivityContextRejectsSpoofingAndPartialFields(t *testing.T) {
	valid := func() sensorEvent {
		event := validSensorInput()
		event.Type = "block"
		event.Verdict = "block"
		event.Host = event.Domain
		event.Path = "/extension-e2e/profile/restart-custom-block"
		event.StatusCode = http.StatusForbidden
		event.Version = "0.2.0"
		return event
	}
	tests := []struct {
		name   string
		mutate func(*sensorEvent)
	}{
		{name: "host mismatch", mutate: func(event *sensorEvent) { event.Host = "attacker.example" }},
		{name: "path missing", mutate: func(event *sensorEvent) { event.Path = "" }},
		{name: "path not absolute", mutate: func(event *sensorEvent) { event.Path = "extension-e2e/block" }},
		{name: "path query", mutate: func(event *sensorEvent) { event.Path += "?spoofed=1" }},
		{name: "path control", mutate: func(event *sensorEvent) { event.Path += "\n" }},
		{name: "path cap", mutate: func(event *sensorEvent) { event.Path = "/" + strings.Repeat("p", 2048) }},
		{name: "status", mutate: func(event *sensorEvent) { event.StatusCode = http.StatusOK }},
		{name: "version missing", mutate: func(event *sensorEvent) { event.Version = "" }},
		{name: "version syntax", mutate: func(event *sensorEvent) { event.Version = "v0.2.0" }},
		{name: "allow context", mutate: func(event *sensorEvent) { event.Type, event.Verdict = "allow", "allow" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event := valid()
			test.mutate(&event)
			if _, _, err := normalizeSensorEvent(event, "sensor-tenant", "device-123"); err == nil {
				t.Fatal("normalizeSensorEvent accepted spoofed or partial block Activity context")
			}
		})
	}
}

func TestNormalizeCurrentSensorBlockRequiresActivityContextWhileLegacyRemainsCompatible(t *testing.T) {
	sparse := validSensorInput()
	sparse.Type = "block"
	sparse.Verdict = "block"
	sparse.RuleIDs = nil
	if _, _, err := normalizeSensorEvent(sparse, "sensor-tenant", "device-123"); err != nil {
		t.Fatalf("legacy sparse block was rejected: %v", err)
	}
	if _, _, err := normalizeCurrentSensorEvent(sparse, "sensor-tenant", "device-123"); err == nil ||
		!strings.Contains(err.Error(), "requires complete Activity context") {
		t.Fatalf("schema-v2 sparse block error = %v", err)
	}

	complete := sparse
	complete.Host = complete.Domain
	complete.Path = "/extension-e2e/profile/application-only-block"
	complete.StatusCode = http.StatusForbidden
	complete.Version = "0.2.0"
	if _, _, err := normalizeCurrentSensorEvent(complete, "sensor-tenant", "device-123"); err != nil {
		t.Fatalf("schema-v2 complete block was rejected: %v", err)
	}
}

func TestSensorEventsSchemaV2PersistsApplicationOnlyBlockActivityContext(t *testing.T) {
	server, _, _, token := newSensorEventsTestServer(t, true)
	snapshot, err := server.rt.policyStore.Snapshot(t.Context(), "sensor-tenant")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = server.rt.policyStore.Mutate(
		t.Context(),
		"sensor-tenant",
		testPolicyMutation(snapshot.Revision, "sensor-application-block-0001", "policy.application_mode"),
		func(document *tenantPolicyDocument) error {
			document.ApplicationMode = applicationpolicy.ModeDenylist
			if document.ApplicationIntents == nil {
				document.ApplicationIntents = make(map[string]applicationpolicy.Intent)
			}
			document.ApplicationIntents["claude"] = applicationpolicy.IntentBlock
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	event := sensorPolicyEvidence(t, server, "claude.ai")
	if event.ApplicationDisposition != applicationpolicy.DispositionBlock {
		t.Fatalf("application decision = %q, want block", event.ApplicationDisposition)
	}
	event.RuleIDs = nil
	event.RuleOutcomes = nil
	event.Path = "/extension-e2e/profile/application-only-block"
	response := postCurrentSensorEvents(t, server, token, []sensorEvent{event})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	if accepted, rejected := sensorEventResult(t, response); accepted != 1 || rejected != 0 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/0", accepted, rejected)
	}

	activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10)
	if len(activity) != 1 || activity[0].Source != "extension" || activity[0].Verdict != "block" ||
		activity[0].Host != event.Host || activity[0].Path != event.Path ||
		activity[0].StatusCode != http.StatusForbidden || activity[0].Version != event.Version ||
		activity[0].ApplicationDisposition != applicationpolicy.DispositionBlock ||
		len(activity[0].MatchedRules) != 1 || activity[0].MatchedRules[0] != applicationPolicyMatchedRuleID ||
		len(activity[0].RuleOutcomes) != 0 {
		t.Fatalf("application-only block Activity = %+v", activity)
	}
}

func TestNormalizeCurrentSensorRuleIDsReservesCanonicalApplicationMarkerSlot(t *testing.T) {
	managedRules := func(count int) []string {
		rules := make([]string, count)
		for index := range rules {
			rules[index] = fmt.Sprintf("rule-%02d", index)
		}
		return rules
	}
	markerAndMaximumRules := append(
		[]string{applicationPolicyMatchedRuleID},
		managedRules(maxSensorRuleIDs)...,
	)
	got, err := normalizeCurrentSensorRuleIDs(markerAndMaximumRules)
	if err != nil {
		t.Fatalf("schema v2 rejected its marker plus %d outcome IDs: %v", maxSensorRuleIDs, err)
	}
	if !slices.Equal(got, markerAndMaximumRules) {
		t.Fatalf("schema v2 changed ordered rule identity: got %v", got)
	}
	if _, err := normalizeSensorRuleIDs(markerAndMaximumRules); err == nil {
		t.Fatal("legacy schema accepted more than 64 total rule IDs")
	}
	maximumRulesWithoutMarker := managedRules(maxSensorRuleIDs)
	if got, err := normalizeCurrentSensorRuleIDs(maximumRulesWithoutMarker); err != nil ||
		!slices.Equal(got, maximumRulesWithoutMarker) {
		t.Fatalf("schema v2 rejected %d ordered outcome IDs without an application marker: %v", maxSensorRuleIDs, err)
	}

	tests := []struct {
		name  string
		rules []string
	}{
		{name: "65 non-marker IDs", rules: managedRules(maxSensorRuleIDs + 1)},
		{
			name:  "misplaced marker",
			rules: []string{"rule-00", applicationPolicyMatchedRuleID},
		},
		{
			name:  "duplicate marker",
			rules: []string{applicationPolicyMatchedRuleID, applicationPolicyMatchedRuleID},
		},
		{
			name:  "marker plus 65 non-marker IDs",
			rules: append([]string{applicationPolicyMatchedRuleID}, managedRules(maxSensorRuleIDs+1)...),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := normalizeCurrentSensorRuleIDs(test.rules); err == nil {
				t.Fatal("schema v2 accepted non-canonical or oversized rule identity")
			}
		})
	}
}

func postSensorEvents(t *testing.T, server *demoServer, token string, events []sensorEvent) *httptest.ResponseRecorder {
	return postSensorEventsWithSchema(t, server, token, 0, events)
}

func postCurrentSensorEvents(t *testing.T, server *demoServer, token string, events []sensorEvent) *httptest.ResponseRecorder {
	return postSensorEventsWithSchema(t, server, token, sensorEventSchemaV2, events)
}

func postSensorEventsWithSchema(t *testing.T, server *demoServer, token string, schemaVersion int, events []sensorEvent) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(sensorEventsReq{SchemaVersion: schemaVersion, Events: events})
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

func TestSensorEventsSchemaV2PreservesSignedRulePrecedence(t *testing.T) {
	server, writer, _, token := newSensorEventsTestServer(t, true)
	event := sensorPolicyEvidence(t, server, "claude.ai")
	event.RuleIDs = []string{applicationPolicyMatchedRuleID, "R-EN-PI-001", "R-EN-OM-001"}
	event.RuleOutcomes = []runtimeRuleOutcome{
		{
			RuleID: "R-EN-PI-001", RuleVersion: builtin.MustLoad().Version,
			ConfiguredAction: ruleActionBlock, EffectiveAction: ruleActionBlock,
			Outcome: string(ruleActionBlock), OverrideApplied: false,
		},
		{
			RuleID: "R-EN-OM-001", RuleVersion: builtin.MustLoad().Version,
			ConfiguredAction: ruleActionMonitor, EffectiveAction: ruleActionMonitor,
			Outcome: string(ruleActionMonitor), OverrideApplied: false,
		},
	}
	response := postCurrentSensorEvents(t, server, token, []sensorEvent{event})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		SchemaVersion int `json:"schema_version"`
		Accepted      int `json:"accepted"`
		Rejected      int `json:"rejected"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.SchemaVersion != sensorEventSchemaV2 || result.Accepted != 1 || result.Rejected != 0 {
		t.Fatalf("schema-v2 response = %+v", result)
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10)
	if len(activity) != 1 || len(activity[0].MatchedRules) != 3 ||
		activity[0].MatchedRules[0] != applicationPolicyMatchedRuleID ||
		activity[0].MatchedRules[1] != "R-EN-PI-001" ||
		activity[0].MatchedRules[2] != "R-EN-OM-001" ||
		len(activity[0].RuleOutcomes) != 2 ||
		activity[0].RuleOutcomes[0].RuleID != "R-EN-PI-001" ||
		activity[0].RuleOutcomes[1].RuleID != "R-EN-OM-001" {
		t.Fatalf("schema-v2 Activity precedence = %+v", activity)
	}
}

func TestSensorEventsSchemaV2RejectsReorderedEvidenceAtomically(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*sensorEvent)
	}{
		{
			name: "outcomes only",
			mutate: func(event *sensorEvent) {
				event.RuleOutcomes[0], event.RuleOutcomes[1] = event.RuleOutcomes[1], event.RuleOutcomes[0]
			},
		},
		{
			name: "rules and outcomes",
			mutate: func(event *sensorEvent) {
				event.RuleIDs[0], event.RuleIDs[1] = event.RuleIDs[1], event.RuleIDs[0]
				event.RuleOutcomes[0], event.RuleOutcomes[1] = event.RuleOutcomes[1], event.RuleOutcomes[0]
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, writer, store, token := newSensorEventsTestServer(t, true)
			event := sensorPolicyEvidence(t, server, "claude.ai")
			event.RuleIDs = []string{"R-EN-PI-001", "R-EN-OM-001"}
			event.RuleOutcomes = []runtimeRuleOutcome{
				{
					RuleID: "R-EN-PI-001", RuleVersion: builtin.MustLoad().Version,
					ConfiguredAction: ruleActionBlock, EffectiveAction: ruleActionBlock,
					Outcome: string(ruleActionBlock), OverrideApplied: false,
				},
				{
					RuleID: "R-EN-OM-001", RuleVersion: builtin.MustLoad().Version,
					ConfiguredAction: ruleActionMonitor, EffectiveAction: ruleActionMonitor,
					Outcome: string(ruleActionMonitor), OverrideApplied: false,
				},
			}
			test.mutate(&event)
			valid := sensorPolicyEvidence(t, server, "claude.ai")
			response := postCurrentSensorEvents(t, server, token, []sensorEvent{event, valid})
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422 body=%s", response.Code, response.Body.String())
			}
			if accepted, rejected := sensorEventResult(t, response); accepted != 0 || rejected != 2 {
				t.Fatalf("accepted/rejected = %d/%d, want 0/2", accepted, rejected)
			}
			if err := writer.Stop(); err != nil {
				t.Fatal(err)
			}
			if len(store.captured()) != 0 || len(server.rt.fleetStore.RecentActivity("sensor-tenant", 10)) != 0 {
				t.Fatal("an atomically rejected schema-v2 batch reached durable storage")
			}
		})
	}
}

func TestSensorEventsSchemaV2RejectsRuleIDOverflowAtomically(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	valid := validSensorInput()
	invalid := validSensorInput()
	invalid.RuleIDs = make([]string, maxSensorRuleIDs+1)
	for index := range invalid.RuleIDs {
		invalid.RuleIDs[index] = fmt.Sprintf("overflow-rule-%02d", index)
	}
	response := postCurrentSensorEvents(t, server, token, []sensorEvent{valid, invalid})
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422 body=%s", response.Code, response.Body.String())
	}
	if accepted, rejected := sensorEventResult(t, response); accepted != 0 || rejected != 2 {
		t.Fatalf("accepted/rejected = %d/%d, want 0/2", accepted, rejected)
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	if records := store.captured(); len(records) != 0 {
		t.Fatalf("atomically rejected boundary batch reached audit storage: %+v", records)
	}
	if activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10); len(activity) != 0 {
		t.Fatalf("atomically rejected boundary batch reached Fleet Activity: %+v", activity)
	}
}

func TestSensorEventsRejectsUnknownSchema(t *testing.T) {
	server, _, _, token := newSensorEventsTestServer(t, true)
	response := postSensorEventsWithSchema(t, server, token, 99, []sensorEvent{validSensorInput()})
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 body=%s", response.Code, response.Body.String())
	}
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
	if activity[0].RequestID != eventID || activity[0].Verdict != "block" ||
		activity[0].Source != "extension" {
		t.Fatalf("fleet request/verdict = %q/%q, want %q/block", activity[0].RequestID, activity[0].Verdict, eventID)
	}
}

func TestSensorAllowRemainsInAuditWithoutDuplicatingFleetUsage(t *testing.T) {
	server, writer, store, token := newSensorEventsTestServer(t, true)
	event := validSensorInput()
	event.RuleIDs = nil
	response := postSensorEvents(t, server, token, []sensorEvent{event})
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	if records := store.captured(); len(records) != 1 || records[0].ID != event.ID {
		t.Fatalf("allow audit records = %+v, want the one submitted event", records)
	}
	if activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10); len(activity) != 0 {
		t.Fatalf("sparse allow duplicated rich Fleet usage: %+v", activity)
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
	if activity := server.rt.fleetStore.RecentActivity("sensor-tenant", 10); len(activity) != 0 {
		t.Fatalf("sparse allow duplicated rich Fleet usage: %+v", activity)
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
