package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/policy"
)

// TestClientBundleOmitsDashboardOnlyRoleFields guards the client wire contract:
// shipped clients decode the bundle strictly, so dashboard-only fields
// (display_name, exclusions, inheritance, and ABAC expressions) must never
// appear in serialized Policies[].
func TestClientBundleOmitsDashboardOnlyRoleFields(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()
	server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		org.TenantID: {{
			Name:        "IT",
			DisplayName: "Platform Engineering",
			Extends:     []string{"employees"},
			When:        `identity.attributes.department == "engineering"`,
			Perms: policy.Permissions{
				Mode:               "monitor",
				ExcludedRules:      []string{"R-EN-PE-001"},
				ExcludedCategories: []string{"RP"},
			},
		}},
	}}
	registerTokenTestDevice(t, server, org, "device-123")
	if !server.rt.fleetStore.SetDeviceRole(org.TenantID, "device-123", "IT") {
		t.Fatal("failed to assign role")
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
	// On the safe default (fail open), the client wire carries none of these —
	// including fail_open, which is only emitted for the non-default posture.
	for _, field := range []string{"display_name", "excluded_rules", "excluded_categories", "extends", "when", "fail_open"} {
		if bytes.Contains(res.Body.Bytes(), []byte(field)) {
			t.Errorf("client bundle leaks field %q on the default posture (breaks strict-decode clients)", field)
		}
	}
	// The exclusion still takes effect without making the strict managed-pack
	// contract incomplete: R-EN-PE-001 remains present but disabled.
	var bundle clientPolicyBundleV2
	if err := json.Unmarshal(res.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	foundExcluded := false
	for _, m := range bundle.ManagedRules {
		if m.ID == "R-EN-PE-001" {
			foundExcluded = true
			if m.Status != ruleStatusDisabled {
				t.Errorf("excluded rule status = %q, want disabled", m.Status)
			}
		}
	}
	if !foundExcluded {
		t.Error("excluded rule was omitted from the complete managed pack")
	}

	// When the tenant opts into fail-closed (non-default), fail_open IS emitted
	// so capable clients honor it.
	server.rt.setDeviceFailOpen(org.TenantID, false)
	res2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123&capability="+clientPolicyCapabilityPriorityAdminV1, nil)
	req2.Header.Set("Authorization", "Bearer "+token)
	server.handleClientPolicyBundle(res2, req2)
	if !bytes.Contains(res2.Body.Bytes(), []byte("\"fail_open\":false")) {
		t.Errorf("fail-closed tenant must emit fail_open:false; got %s", res2.Body.String())
	}
}

// TestManagedRuleExcluded pins the exclusion logic: excluded by ID or category,
// case-insensitive. Fail-closed managed rules are now excludable like any other
// (the former safety floor was lifted so admins have full control).
func TestManagedRuleExcluded(t *testing.T) {
	ids := map[string]bool{"R-EN-PE-001": true}
	cats := map[string]bool{"RP": true}

	cases := []struct {
		name       string
		id, cat    string
		failClosed bool
		want       bool
	}{
		{"excluded by id", "R-EN-PE-001", "PE", false, true},
		{"excluded by category", "R-EN-RP-003", "RP", false, true},
		{"category case-insensitive", "R-EN-RP-003", "rp", false, true},
		{"not excluded", "R-EN-JI-001", "JI", false, false},
		{"fail-closed id now excludable", "R-EN-PE-001", "PE", true, true},
		{"fail-closed category now excludable", "R-EN-RP-003", "RP", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := managedRuleExcluded(tc.id, tc.cat, tc.failClosed, ids, cats); got != tc.want {
				t.Errorf("managedRuleExcluded(%q,%q,failClosed=%v) = %v, want %v", tc.id, tc.cat, tc.failClosed, got, tc.want)
			}
		})
	}
}

// TestClientPolicyBundleExcludesManagedRulesPerPolicy proves per-policy
// exclusions disable the assigned role's managed rules in the bundle without
// omitting them. This preserves the strict complete-pack contract, including
// for rules whose secure migration default came from fail_closed.
func TestClientPolicyBundleExcludesManagedRulesPerPolicy(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()
	server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		org.TenantID: {{
			Name: "IT",
			Perms: policy.Permissions{
				Mode:               "monitor",
				ExcludedRules:      []string{"R-EN-PE-001"},
				ExcludedCategories: []string{"RP", "PI"},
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

	ruleSet := builtin.MustLoad()
	if want := len(ruleSet.Rules) + len(ruleSet.Combos); len(bundle.ManagedRules) != want {
		t.Fatalf("managed controls = %d, want complete pack of %d", len(bundle.ManagedRules), want)
	}
	controls := make(map[string]clientManagedRuleDTO, len(bundle.ManagedRules))
	for _, m := range bundle.ManagedRules {
		controls[m.ID] = m
		if m.OverrideLocked {
			t.Errorf("managed rule %s unexpectedly retained the retired override lock", m.ID)
		}
	}
	for _, id := range []string{"R-EN-PE-001", "R-EN-RP-001", "R-EN-PI-001"} {
		if control, ok := controls[id]; !ok || control.Status != ruleStatusDisabled {
			t.Errorf("excluded control %s = %+v, present=%v; want disabled", id, control, ok)
		}
	}
	if control := controls["R-EN-OM-001"]; control.Status != ruleStatusActive {
		t.Errorf("unexcluded control R-EN-OM-001 = %+v, want active", control)
	}
}
