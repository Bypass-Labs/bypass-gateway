package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/policy"
)

func TestClientPolicyBundleV2ReturnsAtomicEnforcementSnapshot(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()
	registerTokenTestDevice(t, server, org, "device-123")
	token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := server.rt.policyStore.Snapshot(t.Context(), org.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	mutation := testPolicyMutation(initial.Revision, "bundle-policy-0001", "policy.application_mode")
	mutation.SourceScreen = "applications"
	mutation.Target = "tenant_policy"
	_, _, err = server.rt.policyStore.Mutate(t.Context(), org.TenantID, mutation, func(document *tenantPolicyDocument) error {
		document.ApplicationMode = applicationpolicy.ModeAllowlist
		document.ApplicationIntents["chatgpt"] = applicationpolicy.IntentAllow
		now := time.Now().UTC()
		document.Rules = append(document.Rules, tenantRule{
			ID: "rule_custom_1", Version: 1, Name: "Monitor finance secrets", Source: ruleSourceManual,
			Status: ruleStatusActive, ConfiguredAction: ruleActionMonitor, Priority: 42, Severity: "high",
			Conditions: ruleConditions{Applications: []string{"chatgpt"}, Roles: []string{"finance"}, DataTypes: []string{"api_key"}},
			Validation: ruleValidationResult{Valid: true, Errors: []string{}, Warnings: []string{}, CheckedAt: now},
			CreatedAt:  now, UpdatedAt: now,
		})
		document.ManagedRules["R-EN-PI-001"] = managedRuleControl{
			ConfiguredAction: ruleActionMonitor,
			Status:           ruleStatusActive,
			Priority:         7,
			Version:          2,
			UpdatedAt:        now,
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123&capability="+clientPolicyCapabilityPriorityAdminV1, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	server.handleClientPolicyBundle(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	var bundle clientPolicyBundleV2
	if err := json.Unmarshal(res.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	managedPack := builtin.MustLoad()
	if bundle.SchemaVersion != 2 || bundle.PolicyVersion == "" || !validClientBundleVersion(bundle.BundleVersion) || bundle.ApplicationPolicy.Mode != applicationpolicy.ModeAllowlist ||
		len(bundle.ApplicationPolicy.Services) != len(builtinTools) || len(bundle.CustomRules) != 1 || len(bundle.ManagedRules) != len(managedPack.Rules)+len(managedPack.Combos) ||
		bundle.ManagedRulePackVersion != managedPack.Version || bundle.AssignedRole != "" || len(bundle.Policies) != 0 || bundle.EvidenceProof == nil {
		t.Fatalf("bundle=%+v", bundle)
	}
	formerFailClosedFound := false
	defaultPriorityFound := false
	for _, control := range bundle.ManagedRules {
		if control.OverrideLocked {
			t.Fatalf("managed rule %s retained retired override lock", control.ID)
		}
		if control.ID == "R-EN-PI-001" {
			formerFailClosedFound = true
			if control.ConfiguredAction != ruleActionMonitor || control.EffectiveAction != ruleActionMonitor ||
				control.Status != ruleStatusActive || control.Priority != 7 {
				t.Fatalf("former fail-closed tenant control = %+v, want active monitor", control)
			}
		}
		if control.ID == "R-EN-PI-004" {
			defaultPriorityFound = control.Priority == 30
		}
	}
	if !formerFailClosedFound {
		t.Fatal("complete bundle omitted former fail-closed managed rule")
	}
	if !defaultPriorityFound || bundle.CustomRules[0].Priority != 42 {
		t.Fatalf("desktop priorities: default=%v custom=%+v", defaultPriorityFound, bundle.CustomRules)
	}
	unsigned := bundle
	unsigned.BundleVersion = ""
	unsigned.EvidenceProof = nil
	unsignedBytes, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	unsignedHash := sha256.Sum256(unsignedBytes)
	wantBundleVersion := fmt.Sprintf("pb_%x", unsignedHash[:16])
	if bundle.BundleVersion != wantBundleVersion {
		t.Fatalf("priority-bearing bundle_version = %q, want %q", bundle.BundleVersion, wantBundleVersion)
	}
	if err := verifyEvidenceProof(server.rt.orgSigner, bundle.EvidenceProof, org.TenantID, "device-123", evidenceSurfacePB, bundle.PolicyVersion, bundle.BundleVersion); err != nil {
		t.Fatalf("desktop evidence proof: %v", err)
	}
	decision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, "api.openai.com")
	if err != nil || decision.Disposition != applicationpolicy.DispositionAllow ||
		decision.ServiceID != "chatgpt" || !decision.Dependency {
		t.Fatalf("dependency decision=%+v err=%v", decision, err)
	}
	blockedDependency, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, "api.anthropic.com")
	if err != nil || blockedDependency.Disposition != applicationpolicy.DispositionBlock ||
		blockedDependency.ServiceID != "claude" || blockedDependency.Dependency {
		t.Fatalf("unapproved service decision=%+v err=%v", blockedDependency, err)
	}
	unknown, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, "unknown-ai.example")
	if err != nil || unknown.Disposition != applicationpolicy.DispositionBlock {
		t.Fatalf("unknown decision=%+v err=%v", unknown, err)
	}
	denylist := bundle.ApplicationPolicy
	denylist.Mode = applicationpolicy.ModeDenylist
	for index := range denylist.Services {
		if denylist.Services[index].ID == "chatgpt" {
			denylist.Services[index].Intent = applicationpolicy.IntentBlock
		}
	}
	decision, err = applicationpolicy.Evaluate(denylist, "auth.openai.com")
	if err != nil || decision.Disposition != applicationpolicy.DispositionAllow || decision.Matched ||
		decision.ServiceID != "" || decision.Dependency {
		t.Fatalf("denylisted dependency decision=%+v err=%v", decision, err)
	}
}

func TestClientPolicyBundlePreservesLegacyCustomToolWhenCatalogAddsBuiltinDomain(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()
	legacy := MonitoredTool{
		ID: "legacy-kimi", Domain: "kimi.com", Name: "Tenant Kimi",
		Category: "sanctioned", TenantID: org.TenantID,
	}
	server.rt.toolsStore.tools[org.TenantID] = []MonitoredTool{legacy}
	registerTokenTestDevice(t, server, org, "device-legacy-kimi")
	token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"user"}, "device-legacy-kimi")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet,
		"/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-legacy-kimi&capability="+clientPolicyCapabilityPriorityAdminV1, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	server.handleClientPolicyBundle(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	var bundle clientPolicyBundleV2
	if err := json.Unmarshal(res.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	var sawLegacy, sawBuiltin bool
	for _, service := range bundle.ApplicationPolicy.Services {
		sawLegacy = sawLegacy || service.ID == legacy.ID
		sawBuiltin = sawBuiltin || service.ID == "kimi"
	}
	if !sawLegacy || sawBuiltin {
		t.Fatalf("client policy did not preserve the tenant Kimi identity: %+v", bundle.ApplicationPolicy.Services)
	}
}

func TestSensorRuntimeRulesCarryConfiguredAndDefaultPriorities(t *testing.T) {
	document := defaultTenantPolicyDocument()
	document.ManagedRules["R-EN-PI-001"] = managedRuleControl{
		ConfiguredAction: ruleActionBlock, Status: ruleStatusActive, Priority: 7,
	}
	document.Rules = append(document.Rules, tenantRule{
		ID: "custom-priority", Version: 1, Status: ruleStatusActive,
		ConfiguredAction: ruleActionMonitor, Severity: "low", Priority: 42,
		Conditions: ruleConditions{Keywords: []string{"synthetic"}}, Exceptions: ruleConditions{},
	})
	managed, custom := sensorRuntimeRules(tenantPolicySnapshot{Document: document})
	findManaged := func(id string) *clientManagedRuleDTO {
		for index := range managed {
			if managed[index].ID == id {
				return &managed[index]
			}
		}
		return nil
	}
	if got := findManaged("R-EN-PI-001"); got == nil || got.Priority != 7 {
		t.Fatalf("configured managed priority = %+v, want 7", got)
	}
	if got := findManaged("R-EN-PI-004"); got == nil || got.Priority != 30 {
		t.Fatalf("default medium managed priority = %+v, want 30", got)
	}
	if len(custom) != 1 || custom[0].ID != "custom-priority" || custom[0].Priority != 42 {
		t.Fatalf("custom priorities = %+v, want configured 42", custom)
	}
}

func TestClientPolicyBundleCarriesAssignedRoleBudgets(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()
	server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		org.TenantID: {{
			Name: "IT",
			Perms: policy.Permissions{
				Mode: "monitor", Budgets: policy.Budgets{RequestsPerMinute: 1, TokensPerDay: 80},
			},
		}},
	}}
	registerTokenTestDevice(t, server, org, "device-123")
	if !server.rt.fleetStore.SetDeviceRole(org.TenantID, "device-123", "IT") {
		t.Fatal("failed to assign IT role to test device")
	}
	token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123&capability="+clientPolicyCapabilityPriorityAdminV1, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	server.handleClientPolicyBundle(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	var bundle clientPolicyBundleV2
	if err := json.Unmarshal(res.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.AssignedRole != "IT" || len(bundle.Policies) != 1 || bundle.Policies[0].Name != "IT" ||
		bundle.Policies[0].RPM != 1 || bundle.Policies[0].TokensDay != 80 {
		t.Fatalf("assigned role budget bundle = %+v", bundle)
	}
}

func TestClientPolicyBundleRequiresExactSchemaAndDeviceAuth(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()

	wrongSchema := httptest.NewRecorder()
	server.handleClientPolicyBundle(wrongSchema, httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?app_id=app-a&device_id=device-123", nil))
	if wrongSchema.Code != http.StatusNotAcceptable {
		t.Fatalf("schema status=%d body=%s", wrongSchema.Code, wrongSchema.Body.String())
	}
	unsupportedCapability := httptest.NewRecorder()
	server.handleClientPolicyBundle(unsupportedCapability, httptest.NewRequest(http.MethodGet,
		"/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123&capability=unbounded-future", nil))
	if unsupportedCapability.Code != http.StatusNotAcceptable {
		t.Fatalf("capability status=%d body=%s", unsupportedCapability.Code, unsupportedCapability.Body.String())
	}

	registerTokenTestDevice(t, server, org, "device-123")
	unauthorized := httptest.NewRecorder()
	server.handleClientPolicyBundle(unauthorized, httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("auth status=%d body=%s", unauthorized.Code, unauthorized.Body.String())
	}
}

func TestClientUsageAcceptsVersionedRuleOutcomes(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	initial, err := server.rt.policyStore.Snapshot(t.Context(), org.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	mutation := testPolicyMutation(initial.Revision, "usage-policy-0001", "policy.rule_create")
	now := time.Now().UTC()
	published, _, err := server.rt.policyStore.Mutate(t.Context(), org.TenantID, mutation, func(document *tenantPolicyDocument) error {
		document.Rules = append(document.Rules, tenantRule{
			ID: "rule_custom_1", Version: 1, Name: "Monitor credentials", Source: ruleSourceManual,
			Status: ruleStatusActive, ConfiguredAction: ruleActionMonitor, Severity: "high",
			Conditions: ruleConditions{Applications: []string{"chatgpt"}},
			Validation: ruleValidationResult{Valid: true, Errors: []string{}, Warnings: []string{}, CheckedAt: now},
			CreatedAt:  now, UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	registerTokenTestDevice(t, server, org, "device-123")
	token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	bundleVersion := "pb_0123456789abcdef0123456789abcdef"
	proof, err := issueEvidenceProof(server.rt.orgSigner, org.TenantID, "device-123", evidenceSurfacePB, published.Version, bundleVersion)
	if err != nil {
		t.Fatal(err)
	}
	proofJSON, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{
		"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com",
		"path":"/v1/chat/completions","status_code":200,"verdict":"monitor","policy_version":%q,"bundle_version":%q,"evidence_proof":%s,
		"rule_outcomes":[{"rule_id":"rule_custom_1","rule_version":"1","configured_action":"monitor","effective_action":"monitor","outcome":"monitor","override_applied":false}]
	}`, published.Version, bundleVersion, proofJSON)
	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	server.handleClientUsage(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	events := server.rt.fleetStore.RecentActivity(org.TenantID, 10)
	if len(events) != 1 || events[0].PolicyVersion != published.Version || len(events[0].RuleOutcomes) != 1 ||
		len(events[0].MatchedRules) != 1 || events[0].MatchedRules[0] != "rule_custom_1" {
		t.Fatalf("events=%+v", events)
	}

	invalid := strings.Replace(body, `"outcome":"monitor"`, `"outcome":"block"`, 1)
	badReq := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(invalid))
	badReq.Header.Set("Authorization", "Bearer "+token)
	bad := httptest.NewRecorder()
	server.handleClientUsage(bad, badReq)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid status=%d body=%s", bad.Code, bad.Body.String())
	}
}
