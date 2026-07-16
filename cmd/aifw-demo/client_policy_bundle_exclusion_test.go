package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/policy"
)

// TestClientBundleOmitsDashboardOnlyRoleFields guards the client wire contract:
// shipped clients decode the bundle strictly, so dashboard-only fields
// (display_name, excluded_rules, excluded_categories) must never appear in the
// serialized Policies[] — even for a renamed role with exclusions.
func TestClientBundleOmitsDashboardOnlyRoleFields(t *testing.T) {
	server, org := newClientUsageAuthTestServer(t)
	server.rt.policyStore = NewPolicyLifecycleStore()
	server.rt.toolsStore = NewToolsStore()
	server.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		org.TenantID: {{
			Name:        "IT",
			DisplayName: "Platform Engineering",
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
	req := httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	server.handleClientPolicyBundle(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	// On the safe default (fail open), the client wire carries none of these —
	// including fail_open, which is only emitted for the non-default posture.
	for _, field := range []string{"display_name", "excluded_rules", "excluded_categories", "fail_open"} {
		if bytes.Contains(res.Body.Bytes(), []byte(field)) {
			t.Errorf("client bundle leaks field %q on the default posture (breaks strict-decode clients)", field)
		}
	}
	// The exclusions still took effect: R-EN-PE-001 is dropped from managed rules.
	var bundle clientPolicyBundleV2
	if err := json.Unmarshal(res.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	for _, m := range bundle.ManagedRules {
		if m.ID == "R-EN-PE-001" {
			t.Errorf("excluded rule still present despite field strip")
		}
	}

	// When the tenant opts into fail-closed (non-default), fail_open IS emitted
	// so capable clients honor it.
	server.rt.setDeviceFailOpen(org.TenantID, false)
	res2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123", nil)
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
// exclusions filter the assigned role's managed rules in the bundle — an
// excluded ID and an excluded category are dropped, but a fail-closed rule in
// an excluded category (R-EN-PI-001) survives the floor.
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

	req := httptest.NewRequest(http.MethodGet, "/api/client/policy-bundle?schema_version=2&app_id=app-a&device_id=device-123", nil)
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

	present := map[string]bool{}
	for _, m := range bundle.ManagedRules {
		present[m.ID] = true
		if m.ID == "R-EN-PE-001" {
			t.Errorf("excluded rule R-EN-PE-001 leaked into bundle")
		}
		// The RP and PI categories are excluded — every rule in them is now
		// dropped, including former fail-closed detectors (the floor was lifted).
		if strings.HasPrefix(m.ID, "R-EN-RP-") {
			t.Errorf("excluded RP-category rule %s leaked into bundle", m.ID)
		}
		if strings.HasPrefix(m.ID, "R-EN-PI-") {
			t.Errorf("excluded PI-category rule %s leaked into bundle", m.ID)
		}
	}
	// Fail-closed rules in an excluded category are now dropped too.
	if present["R-EN-PI-001"] {
		t.Errorf("R-EN-PI-001 should be excluded now that the fail-closed floor is lifted")
	}
	if len(bundle.ManagedRules) == 0 {
		t.Fatalf("bundle carries no managed rules")
	}
}
