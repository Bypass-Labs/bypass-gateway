package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/detection/rules/legacyv1014"
	"github.com/aifw/aifw/internal/policy"
)

// These DTOs intentionally duplicate the strict v1.0.14 desktop wire instead
// of reusing current server types. Adding a field to the default response must
// fail this regression exactly as it would fail a shipped legacy client.
type legacyV1014ClientRole struct {
	Name        string   `json:"name"`
	Sensitive   bool     `json:"sensitive"`
	ToolsAllow  []string `json:"tools_allow"`
	ToolsDeny   []string `json:"tools_deny"`
	ScopesAllow []string `json:"scopes_allow"`
	ScopesDeny  []string `json:"scopes_deny"`
	TopicsDeny  []string `json:"topics_deny"`
	ModelsAllow []string `json:"models_allow"`
	TokensDay   int      `json:"tokens_per_day"`
	RPM         int      `json:"requests_per_minute"`
	PIIPolicy   string   `json:"pii_policy"`
	Mode        string   `json:"mode"`
}

type legacyV1014ManagedRule struct {
	ID               string     `json:"id"`
	Version          string     `json:"version"`
	Status           ruleStatus `json:"status"`
	ConfiguredAction ruleAction `json:"configured_action"`
	EffectiveAction  ruleAction `json:"effective_action"`
	OverrideLocked   bool       `json:"override_locked"`
}

type legacyV1014RuleConditions struct {
	Applications []string `json:"applications"`
	Roles        []string `json:"roles"`
	DataTypes    []string `json:"data_types"`
	Keywords     []string `json:"keywords"`
}

type legacyV1014CustomRule struct {
	ID               string                    `json:"id"`
	Version          int64                     `json:"version"`
	Status           ruleStatus                `json:"status"`
	ConfiguredAction ruleAction                `json:"configured_action"`
	EffectiveAction  ruleAction                `json:"effective_action"`
	Conditions       legacyV1014RuleConditions `json:"conditions"`
	Exceptions       legacyV1014RuleConditions `json:"exceptions"`
}

type legacyV1014ApplicationDependency struct {
	Domain       string                                   `json:"domain"`
	Capabilities []applicationpolicy.DependencyCapability `json:"capabilities"`
}

type legacyV1014ApplicationService struct {
	ID           string                             `json:"id"`
	Domain       string                             `json:"domain"`
	Aliases      []string                           `json:"aliases,omitempty"`
	Dependencies []legacyV1014ApplicationDependency `json:"dependencies,omitempty"`
	Intent       applicationpolicy.Intent           `json:"intent"`
}

type legacyV1014ApplicationSnapshot struct {
	Version  string                          `json:"version"`
	Mode     applicationpolicy.Mode          `json:"mode"`
	Services []legacyV1014ApplicationService `json:"services"`
}

type legacyV1014PolicyBundle struct {
	SchemaVersion          int                            `json:"schema_version"`
	BundleVersion          string                         `json:"bundle_version"`
	PolicyVersion          string                         `json:"policy_version"`
	AssignedRole           string                         `json:"assigned_role"`
	Policies               []legacyV1014ClientRole        `json:"policies"`
	ApplicationPolicy      legacyV1014ApplicationSnapshot `json:"application_policy"`
	ManagedRulePackVersion string                         `json:"managed_rule_pack_version"`
	ManagedRules           []legacyV1014ManagedRule       `json:"managed_rules"`
	CustomRules            []legacyV1014CustomRule        `json:"custom_rules"`
	EvidenceProof          *evidenceProof                 `json:"evidence_proof,omitempty"`
}

func decodeLegacyV1014PolicyBundle(raw []byte) (legacyV1014PolicyBundle, error) {
	var bundle legacyV1014PolicyBundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return legacyV1014PolicyBundle{}, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return legacyV1014PolicyBundle{}, fmt.Errorf("trailing legacy policy data: %v", err)
	}
	return bundle, nil
}

// These DTOs independently freeze the strict desktop contract shipped in
// v1.0.15, v1.0.16, and v1.0.17. Those clients accept fail_open and
// traffic_modes, but know neither priority nor traffic_exclusions.
type strictV1015ToV1017ClientRole struct {
	Name        string   `json:"name"`
	Sensitive   bool     `json:"sensitive"`
	ToolsAllow  []string `json:"tools_allow"`
	ToolsDeny   []string `json:"tools_deny"`
	ScopesAllow []string `json:"scopes_allow"`
	ScopesDeny  []string `json:"scopes_deny"`
	TopicsDeny  []string `json:"topics_deny"`
	ModelsAllow []string `json:"models_allow"`
	TokensDay   int      `json:"tokens_per_day"`
	RPM         int      `json:"requests_per_minute"`
	PIIPolicy   string   `json:"pii_policy"`
	Mode        string   `json:"mode"`
}

type strictV1015ToV1017ManagedRule struct {
	ID               string     `json:"id"`
	Version          string     `json:"version"`
	Status           ruleStatus `json:"status"`
	ConfiguredAction ruleAction `json:"configured_action"`
	EffectiveAction  ruleAction `json:"effective_action"`
	OverrideLocked   bool       `json:"override_locked"`
}

type strictV1015ToV1017RuleConditions struct {
	Applications []string `json:"applications"`
	Roles        []string `json:"roles"`
	DataTypes    []string `json:"data_types"`
	Keywords     []string `json:"keywords"`
}

type strictV1015ToV1017CustomRule struct {
	ID               string                           `json:"id"`
	Version          int64                            `json:"version"`
	Status           ruleStatus                       `json:"status"`
	ConfiguredAction ruleAction                       `json:"configured_action"`
	EffectiveAction  ruleAction                       `json:"effective_action"`
	Conditions       strictV1015ToV1017RuleConditions `json:"conditions"`
	Exceptions       strictV1015ToV1017RuleConditions `json:"exceptions"`
}

type strictV1015ToV1017ApplicationDependency struct {
	Domain       string                                   `json:"domain"`
	Capabilities []applicationpolicy.DependencyCapability `json:"capabilities"`
}

type strictV1015ToV1017ApplicationService struct {
	ID           string                                    `json:"id"`
	Domain       string                                    `json:"domain"`
	Aliases      []string                                  `json:"aliases,omitempty"`
	Dependencies []strictV1015ToV1017ApplicationDependency `json:"dependencies,omitempty"`
	Intent       applicationpolicy.Intent                  `json:"intent"`
}

type strictV1015ToV1017ApplicationSnapshot struct {
	Version  string                                 `json:"version"`
	Mode     applicationpolicy.Mode                 `json:"mode"`
	Services []strictV1015ToV1017ApplicationService `json:"services"`
}

type strictV1015ToV1017EvidenceProof struct {
	Version   string `json:"version"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

type strictV1015ToV1017PolicyBundle struct {
	SchemaVersion          int                                   `json:"schema_version"`
	BundleVersion          string                                `json:"bundle_version"`
	PolicyVersion          string                                `json:"policy_version"`
	AssignedRole           string                                `json:"assigned_role"`
	Policies               []strictV1015ToV1017ClientRole        `json:"policies"`
	ApplicationPolicy      strictV1015ToV1017ApplicationSnapshot `json:"application_policy"`
	ManagedRulePackVersion string                                `json:"managed_rule_pack_version"`
	ManagedRules           []strictV1015ToV1017ManagedRule       `json:"managed_rules"`
	CustomRules            []strictV1015ToV1017CustomRule        `json:"custom_rules"`
	FailOpen               *bool                                 `json:"fail_open,omitempty"`
	TrafficModes           map[string]string                     `json:"traffic_modes,omitempty"`
	EvidenceProof          *strictV1015ToV1017EvidenceProof      `json:"evidence_proof,omitempty"`
}

func decodeStrictV1015ToV1017PolicyBundle(raw []byte) (strictV1015ToV1017PolicyBundle, error) {
	var bundle strictV1015ToV1017PolicyBundle
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return strictV1015ToV1017PolicyBundle{}, err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return strictV1015ToV1017PolicyBundle{}, fmt.Errorf("trailing v1.0.15-v1.0.17 policy data: %v", err)
	}
	return bundle, nil
}

func enrollPolicyBundleTestDevice(t *testing.T, server *demoServer, version string) string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"schema_version": clientEnrollmentSchemaVersion,
		"client_version": version,
		"client_build":   "policy-wire-compat-test",
		"app_id":         "app-a",
		"device_id":      "device-123",
		"device": map[string]string{
			"hostname": "policy-wire-client",
			"os":       "linux",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(body))
	req.Header.Set("X-WCF-Enrollment-Schema", "1")
	res := httptest.NewRecorder()
	server.handleClientEnroll(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("enroll v%s: status=%d body=%s", version, res.Code, res.Body.String())
	}
	var response struct {
		AuthToken string `json:"auth_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil || response.AuthToken == "" {
		t.Fatalf("decode enrollment response: token=%q err=%v", response.AuthToken, err)
	}
	return response.AuthToken
}

func currentApplicationSnapshot(snapshot legacyV1014ApplicationSnapshot) applicationpolicy.Snapshot {
	result := applicationpolicy.Snapshot{Version: snapshot.Version, Mode: snapshot.Mode, Services: make([]applicationpolicy.Service, len(snapshot.Services))}
	for i, service := range snapshot.Services {
		dependencies := make([]applicationpolicy.Dependency, len(service.Dependencies))
		for j, dependency := range service.Dependencies {
			dependencies[j] = applicationpolicy.Dependency{Domain: dependency.Domain, Capabilities: dependency.Capabilities}
		}
		result.Services[i] = applicationpolicy.Service{
			ID: service.ID, Domain: service.Domain, Aliases: service.Aliases,
			Dependencies: dependencies, Intent: service.Intent,
		}
	}
	return result
}

func validateLegacyV1014PolicyBundle(bundle legacyV1014PolicyBundle) error {
	if bundle.SchemaVersion != 2 || strings.TrimSpace(bundle.PolicyVersion) == "" || strings.TrimSpace(bundle.BundleVersion) == "" {
		return errors.New("invalid legacy bundle identity")
	}
	if bundle.EvidenceProof == nil || bundle.EvidenceProof.Version != "1" || strings.TrimSpace(bundle.EvidenceProof.KeyID) == "" {
		return errors.New("invalid legacy evidence proof")
	}
	if signature, err := base64.RawURLEncoding.DecodeString(bundle.EvidenceProof.Signature); err != nil || len(signature) != 64 {
		return errors.New("invalid legacy evidence signature")
	}
	unsigned := bundle
	unsigned.BundleVersion = ""
	unsigned.EvidenceProof = nil
	unsignedJSON, err := json.Marshal(unsigned)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(unsignedJSON)
	if bundle.BundleVersion != "pb_"+hex.EncodeToString(hash[:16]) {
		return errors.New("legacy bundle hash mismatch")
	}
	if len(bundle.Policies) > 256 {
		return errors.New("too many legacy policies")
	}
	seenRoles := make(map[string]bool, len(bundle.Policies))
	for _, role := range bundle.Policies {
		role.Name = strings.TrimSpace(role.Name)
		if role.Name == "" || seenRoles[role.Name] || (role.Mode != "" && role.Mode != "block" && role.Mode != "monitor" && role.Mode != "shadow") ||
			(role.PIIPolicy != "" && role.PIIPolicy != "block" && role.PIIPolicy != "redact" && role.PIIPolicy != "log") ||
			role.TokensDay < 0 || role.TokensDay > policy.MaxTokensPerDay || role.RPM < 0 || role.RPM > policy.MaxRequestsPerMinute {
			return fmt.Errorf("invalid legacy policy %q", role.Name)
		}
		seenRoles[role.Name] = true
	}
	if bundle.AssignedRole != "" && !seenRoles[strings.TrimSpace(bundle.AssignedRole)] {
		return errors.New("legacy assigned role is absent")
	}
	application, err := applicationpolicy.Validate(currentApplicationSnapshot(bundle.ApplicationPolicy))
	if err != nil {
		return fmt.Errorf("legacy application policy: %w", err)
	}
	applicationPrefix := bundle.PolicyVersion + ".apps_"
	if !strings.HasPrefix(application.Version, applicationPrefix) || len(application.Version) != len(applicationPrefix)+12 {
		return errors.New("legacy application policy version is unbound")
	}
	ruleSet := legacyv1014.MustLoad()
	if bundle.ManagedRulePackVersion != ruleSet.Version || len(bundle.ManagedRules) != len(ruleSet.Rules)+len(ruleSet.Combos) {
		return errors.New("legacy managed pack is incomplete")
	}
	known := make(map[string]bool, len(bundle.ManagedRules))
	for _, rule := range ruleSet.Rules {
		known[rule.ID] = rule.FailClosed
	}
	for _, rule := range ruleSet.Combos {
		known[rule.ID] = rule.FailClosed
	}
	seenRules := make(map[string]bool, len(bundle.ManagedRules))
	for _, rule := range bundle.ManagedRules {
		failClosed, exists := known[rule.ID]
		if !exists || seenRules[rule.ID] || rule.Version != bundle.ManagedRulePackVersion ||
			(rule.Status != ruleStatusActive && rule.Status != ruleStatusDisabled) ||
			(rule.ConfiguredAction != ruleActionMonitor && rule.ConfiguredAction != ruleActionBlock) ||
			(rule.EffectiveAction != ruleActionMonitor && rule.EffectiveAction != ruleActionBlock) {
			return fmt.Errorf("invalid legacy managed rule %q", rule.ID)
		}
		if failClosed && (rule.Status != ruleStatusActive || rule.EffectiveAction != ruleActionBlock || !rule.OverrideLocked) {
			return fmt.Errorf("legacy fail-closed rule %q was weakened", rule.ID)
		}
		seenRules[rule.ID] = true
	}
	if len(bundle.CustomRules) > 1000 {
		return errors.New("too many legacy custom rules")
	}
	seenCustom := make(map[string]bool, len(bundle.CustomRules))
	for _, rule := range bundle.CustomRules {
		if strings.TrimSpace(rule.ID) == "" || rule.Version < 1 || seenCustom[rule.ID] || rule.Status != ruleStatusActive ||
			(rule.ConfiguredAction != ruleActionMonitor && rule.ConfiguredAction != ruleActionBlock) ||
			(rule.EffectiveAction != ruleActionMonitor && rule.EffectiveAction != ruleActionBlock) ||
			len(rule.Conditions.Applications)+len(rule.Conditions.Roles)+len(rule.Conditions.DataTypes)+len(rule.Conditions.Keywords) == 0 {
			return fmt.Errorf("invalid legacy custom rule %q", rule.ID)
		}
		seenCustom[rule.ID] = true
	}
	return nil
}

func TestDefaultClientPolicyBundleRemainsV1014Compatible(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()
	server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		org.TenantID: {{
			Name: "IT", DisplayName: "Platform Engineering", Extends: []string{"employees"},
			When: `identity.attributes.department == "engineering"`,
			Perms: policy.Permissions{
				Mode: "monitor", ExcludedRules: []string{"R-EN-PE-001"}, ExcludedCategories: []string{"PI"},
			},
		}},
	}}
	token := enrollPolicyBundleTestDevice(t, server, "1.0.14")
	if !server.rt.fleetStore.SetDeviceRole(org.TenantID, "device-123", "IT") {
		t.Fatal("failed to assign test role")
	}

	initial, err := server.rt.policyStore.Snapshot(t.Context(), org.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	mutation := testPolicyMutation(initial.Revision, "legacy-bundle-0001", "policy.rule_create")
	now := time.Now().UTC()
	_, _, err = server.rt.policyStore.Mutate(t.Context(), org.TenantID, mutation, func(document *tenantPolicyDocument) error {
		document.ManagedRules["R-EN-PI-001"] = managedRuleControl{
			ConfiguredAction: ruleActionMonitor, Status: ruleStatusDisabled, Priority: 7, Version: 2, UpdatedAt: now,
		}
		document.Rules = append(document.Rules, tenantRule{
			ID: "legacy-custom", Version: 1, Name: "Legacy custom", Source: ruleSourceManual,
			Status: ruleStatusActive, ConfiguredAction: ruleActionMonitor, Priority: 42, Severity: "high",
			Conditions: ruleConditions{Keywords: []string{"legacy custom"}},
			Validation: ruleValidationResult{Valid: true, Errors: []string{}, Warnings: []string{}, CheckedAt: now},
			CreatedAt:  now, UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	server.rt.setDeviceFailOpen(org.TenantID, false)
	server.rt.setDeviceTrafficMode(org.TenantID, "linux", "all_plus_exclusions")
	server.rt.setDeviceTrafficExclusions(org.TenantID, "linux", []trafficExclusion{{Type: "host", Value: "legacy.example"}})

	req := httptest.NewRequest(http.MethodGet,
		"/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	server.handleClientPolicyBundle(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	for _, forbidden := range [][]byte{
		[]byte(`"priority"`), []byte(`"fail_open"`), []byte(`"traffic_modes"`), []byte(`"traffic_exclusions"`),
		[]byte(`"display_name"`), []byte(`"excluded_rules"`), []byte(`"excluded_categories"`),
		[]byte(`"extends"`), []byte(`"when"`),
	} {
		if bytes.Contains(res.Body.Bytes(), forbidden) {
			t.Fatalf("default bundle leaked post-v1.0.14 field %s: %s", forbidden, res.Body.String())
		}
	}

	bundle, err := decodeLegacyV1014PolicyBundle(res.Body.Bytes())
	if err != nil {
		t.Fatalf("strict v1.0.14 decode failed: %v\n%s", err, res.Body.String())
	}
	if err := validateLegacyV1014PolicyBundle(bundle); err != nil {
		t.Fatalf("v1.0.14 validation failed: %v", err)
	}
	unsigned := bundle
	unsigned.BundleVersion = ""
	unsigned.EvidenceProof = nil
	unsignedJSON, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(unsignedJSON)
	wantBundleVersion := "pb_" + hex.EncodeToString(hash[:16])
	if bundle.BundleVersion != wantBundleVersion {
		t.Fatalf("legacy bundle hash = %q, want %q", bundle.BundleVersion, wantBundleVersion)
	}

	if bundle.ManagedRulePackVersion != legacyv1014.Version {
		t.Fatalf("legacy managed pack version = %q, want frozen v1.0.14 version %q", bundle.ManagedRulePackVersion, legacyv1014.Version)
	}
	sourceHash := sha256.Sum256(legacyv1014.RawYAML())
	if got, want := hex.EncodeToString(sourceHash[:]), "29dd6b3a2cabd3bb09c6c70c4b9a9ede28321c3bfa55a595d67fcc7f696247e8"; got != want {
		t.Fatalf("legacy managed pack source SHA-256 = %q, want %q", got, want)
	}
	ruleSet := legacyv1014.MustLoad()
	if len(bundle.ManagedRules) != len(ruleSet.Rules)+len(ruleSet.Combos) {
		t.Fatalf("legacy managed pack = %d rules, want %d", len(bundle.ManagedRules), len(ruleSet.Rules)+len(ruleSet.Combos))
	}
	failClosed := make(map[string]bool, len(bundle.ManagedRules))
	for _, rule := range ruleSet.Rules {
		failClosed[rule.ID] = rule.FailClosed
	}
	for _, rule := range ruleSet.Combos {
		failClosed[rule.ID] = rule.FailClosed
	}
	controls := make(map[string]legacyV1014ManagedRule, len(bundle.ManagedRules))
	for _, control := range bundle.ManagedRules {
		controls[control.ID] = control
		if failClosed[control.ID] && (control.Status != ruleStatusActive ||
			control.ConfiguredAction != ruleActionBlock || control.EffectiveAction != ruleActionBlock || !control.OverrideLocked) {
			t.Fatalf("legacy fail-closed control was weakened: %+v", control)
		}
	}
	if control := controls["R-EN-PE-001"]; control.Status != ruleStatusDisabled {
		t.Fatalf("legacy non-fail-closed exclusion = %+v, want disabled", control)
	}
	if len(bundle.CustomRules) != 1 || bundle.CustomRules[0].ID != "legacy-custom" {
		t.Fatalf("legacy custom rules = %+v", bundle.CustomRules)
	}
	if err := verifyEvidenceProof(server.rt.orgSigner, bundle.EvidenceProof, org.TenantID, "device-123",
		evidenceSurfacePB, bundle.PolicyVersion, bundle.BundleVersion); err != nil {
		t.Fatalf("legacy bundle proof: %v", err)
	}
}

func TestStrictV1015ToV1017AndEmptyRolloutFallbackPolicyWire(t *testing.T) {
	tests := []struct {
		name    string
		version string
	}{
		{name: "rollout-empty-version", version: ""},
		{name: "v1.0.15", version: "1.0.15"},
		{name: "v1.0.16", version: "1.0.16"},
		{name: "v1.0.17", version: "1.0.17"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, org := newClientUsageAuthTestServer(t)
			server.rt.policyStore = NewPolicyLifecycleStore()
			server.rt.toolsStore = NewToolsStore()
			server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
				org.TenantID: {{
					Name: "IT",
					Perms: policy.Permissions{
						Mode: "monitor", ExcludedRules: []string{"R-EN-PI-002"},
					},
				}},
			}}

			var token string
			if test.version == "" {
				registerTokenTestDevice(t, server, org, "device-123")
				var err error
				token, err = server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"user"}, "device-123")
				if err != nil {
					t.Fatal(err)
				}
				// Existing rows may have a telemetry-derived display version. The
				// rollout fallback is based only on the empty trusted enrollment
				// version and must not be steered by that mutable field.
				if updated, err := server.rt.fleetStore.SetDeviceVersionContext(
					t.Context(), org.TenantID, "device-123", "1.0.14",
				); err != nil || !updated {
					t.Fatalf("set conflicting telemetry version: updated=%t err=%v", updated, err)
				}
			} else {
				token = enrollPolicyBundleTestDevice(t, server, test.version)
			}
			if !server.rt.fleetStore.SetDeviceRole(org.TenantID, "device-123", "IT") {
				t.Fatal("failed to assign test role")
			}

			initial, err := server.rt.policyStore.Snapshot(t.Context(), org.TenantID)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			_, _, err = server.rt.policyStore.Mutate(t.Context(), org.TenantID,
				testPolicyMutation(initial.Revision, "no-priority-wire-0001", "policy.rule_edit"),
				func(document *tenantPolicyDocument) error {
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
			server.rt.setDeviceFailOpen(org.TenantID, false)
			server.rt.setDeviceTrafficMode(org.TenantID, "windows", "all")
			server.rt.setDeviceTrafficMode(org.TenantID, "linux", "all_plus_exclusions")
			server.rt.setDeviceTrafficExclusions(org.TenantID, "linux", []trafficExclusion{{Type: "host", Value: "direct.example"}})

			req := httptest.NewRequest(http.MethodGet,
				"/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			server.handleClientPolicyBundle(res, req)
			if res.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
			}
			for _, forbidden := range [][]byte{[]byte(`"priority"`), []byte(`"traffic_exclusions"`)} {
				if bytes.Contains(res.Body.Bytes(), forbidden) {
					t.Fatalf("no-priority bundle leaked unsupported field %s: %s", forbidden, res.Body.String())
				}
			}

			bundle, err := decodeStrictV1015ToV1017PolicyBundle(res.Body.Bytes())
			if err != nil {
				t.Fatalf("strict %s decode failed: %v\n%s", test.name, err, res.Body.String())
			}
			if bundle.FailOpen == nil || *bundle.FailOpen {
				t.Fatalf("fail_open = %v, want explicit false", bundle.FailOpen)
			}
			if bundle.TrafficModes["windows"] != "all" || bundle.TrafficModes["linux"] != "all_plus_exclusions" {
				t.Fatalf("traffic_modes = %+v, want windows=all and linux=all_plus_exclusions", bundle.TrafficModes)
			}

			current := builtin.MustLoad()
			if bundle.ManagedRulePackVersion != current.Version || len(bundle.ManagedRules) != len(current.Rules)+len(current.Combos) {
				t.Fatalf("managed pack = %q/%d, want %q/%d", bundle.ManagedRulePackVersion, len(bundle.ManagedRules),
					current.Version, len(current.Rules)+len(current.Combos))
			}
			sourceHash := sha256.Sum256(builtin.RawYAML())
			if got, want := hex.EncodeToString(sourceHash[:]), "8e27b1dbb27f1796b6d0d8afcd834f87fd3f6b69c31e8ac930778f432a787d7f"; got != want {
				t.Fatalf("current managed pack source SHA-256 = %q, want %q", got, want)
			}
			known := make(map[string]bool, len(bundle.ManagedRules))
			for _, rule := range current.Rules {
				known[rule.ID] = true
			}
			for _, combo := range current.Combos {
				known[combo.ID] = true
			}
			controls := make(map[string]strictV1015ToV1017ManagedRule, len(bundle.ManagedRules))
			for _, control := range bundle.ManagedRules {
				if !known[control.ID] || control.Version != current.Version {
					t.Fatalf("unsupported managed control: %+v", control)
				}
				delete(known, control.ID)
				controls[control.ID] = control
			}
			if len(known) != 0 {
				t.Fatalf("current pack omitted controls: %v", known)
			}
			if control := controls["R-EN-PI-001"]; control.Status != ruleStatusActive ||
				control.ConfiguredAction != ruleActionMonitor || control.EffectiveAction != ruleActionMonitor || control.OverrideLocked {
				t.Fatalf("former fail-closed tenant Monitor was not respected: %+v", control)
			}
			if control := controls["R-EN-PI-002"]; control.Status != ruleStatusDisabled || control.OverrideLocked {
				t.Fatalf("former fail-closed role exclusion was not respected: %+v", control)
			}

			unsigned := bundle
			unsigned.BundleVersion = ""
			unsigned.EvidenceProof = nil
			unsignedJSON, err := json.Marshal(unsigned)
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(unsignedJSON)
			if want := "pb_" + hex.EncodeToString(hash[:16]); bundle.BundleVersion != want {
				t.Fatalf("bundle hash = %q, want %q", bundle.BundleVersion, want)
			}
			if bundle.EvidenceProof == nil {
				t.Fatal("bundle evidence proof is absent")
			}
			proof := &evidenceProof{
				Version: bundle.EvidenceProof.Version, KeyID: bundle.EvidenceProof.KeyID, Signature: bundle.EvidenceProof.Signature,
			}
			if err := verifyEvidenceProof(server.rt.orgSigner, proof, org.TenantID, "device-123",
				evidenceSurfacePB, bundle.PolicyVersion, bundle.BundleVersion); err != nil {
				t.Fatalf("bundle proof: %v", err)
			}
		})
	}
}

func TestNoCapabilityWireProfileSelectionIsClosedToKnownShippedVersions(t *testing.T) {
	tests := []struct {
		version     string
		wantProfile clientPolicyWireProfile
		wantPack    string
	}{
		{version: "", wantProfile: clientPolicyWireCurrentNoPriority, wantPack: builtin.MustLoad().Version},
		{version: "1.0.13", wantProfile: clientPolicyWireV1014, wantPack: legacyv1014.Version},
		{version: "1.0.14", wantProfile: clientPolicyWireV1014, wantPack: legacyv1014.Version},
		{version: "1.0.15", wantProfile: clientPolicyWireCurrentNoPriority, wantPack: builtin.MustLoad().Version},
		{version: "1.0.16", wantProfile: clientPolicyWireCurrentNoPriority, wantPack: builtin.MustLoad().Version},
		{version: "1.0.17", wantProfile: clientPolicyWireCurrentNoPriority, wantPack: builtin.MustLoad().Version},
		{version: "1.0.18", wantProfile: clientPolicyWireV1014, wantPack: legacyv1014.Version},
		{version: "v1.0.17", wantProfile: clientPolicyWireV1014, wantPack: legacyv1014.Version},
		{version: "dev", wantProfile: clientPolicyWireV1014, wantPack: legacyv1014.Version},
	}
	for _, test := range tests {
		name := test.version
		if name == "" {
			name = "empty-rollout-fallback"
		}
		t.Run(name, func(t *testing.T) {
			profile := clientPolicyNoCapabilityWireProfile(test.version)
			if profile != test.wantProfile {
				t.Fatalf("version %q selected profile %d, want %d", test.version, profile, test.wantProfile)
			}
			if got := profile.managedRuleSet().Version; got != test.wantPack {
				t.Fatalf("version %q selected pack %q, want %q", test.version, got, test.wantPack)
			}
		})
	}
}
