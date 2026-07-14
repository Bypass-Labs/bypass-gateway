package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/policy"
)

func TestApplicationIdentityMutationSerializesWithFirstPolicyReference(t *testing.T) {
	tools := NewToolsStore()
	policies := NewPolicyLifecycleStore()
	roles := &roleManager{tenantRoles: map[string][]policy.Role{"acme": defaultTenantRoles()}}
	policies.BindReferenceCatalogs(tools, roles)

	tool, err := tools.Add(t.Context(), "acme", MonitoredTool{Domain: "before.example", Name: "Before"})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := policies.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}

	publicationEntered := make(chan struct{})
	releasePublication := make(chan struct{})
	publicationDone := make(chan error, 1)
	go func() {
		mutation := testPolicyMutation(initial.Revision, "catalog-race-app-publish", "policy.application_change")
		_, _, mutateErr := policies.Mutate(t.Context(), "acme", mutation, func(document *tenantPolicyDocument) error {
			close(publicationEntered)
			<-releasePublication
			document.ApplicationIntents[tool.ID] = applicationpolicy.IntentAllow
			return nil
		})
		publicationDone <- mutateErr
	}()
	<-publicationEntered

	changedDomain := "after.example"
	type updateResult struct {
		updated bool
		err     error
	}
	updateDone := make(chan updateResult, 1)
	go func() {
		_, updated, updateErr := tools.UpdateWithPolicyGuard(t.Context(), policies, "acme", tool.ID, MonitoredToolUpdate{Domain: &changedDomain})
		updateDone <- updateResult{updated: updated, err: updateErr}
	}()
	select {
	case result := <-updateDone:
		t.Fatalf("domain update escaped an in-flight publication: %+v", result)
	case <-time.After(50 * time.Millisecond):
	}

	close(releasePublication)
	if err := <-publicationDone; err != nil {
		t.Fatalf("publish first reference: %v", err)
	}
	result := <-updateDone
	if result.updated || !errors.Is(result.err, errApplicationReferencedByPolicy) {
		t.Fatalf("guarded domain update = (%t, %v)", result.updated, result.err)
	}
	listed, err := tools.List(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range listed {
		if candidate.ID == tool.ID && candidate.Domain != "before.example" {
			t.Fatalf("referenced application domain changed to %q", candidate.Domain)
		}
	}
}

func TestRoleIdentityMutationSerializesAndRetainsHistoricalNames(t *testing.T) {
	roles := &roleManager{tenantRoles: map[string][]policy.Role{
		"acme": {{Name: "finance"}, {Name: "engineering"}},
	}}
	policies := NewPolicyLifecycleStore()
	tools := NewToolsStore()
	policies.BindReferenceCatalogs(tools, roles)
	server := &demoServer{rt: &demoRuntime{policyStore: policies, toolsStore: tools, roleMgr: roles}}

	initial, err := policies.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	publicationEntered := make(chan struct{})
	releasePublication := make(chan struct{})
	publicationDone := make(chan error, 1)
	go func() {
		mutation := testPolicyMutation(initial.Revision, "catalog-race-role-publish", "policy.rule_create")
		_, _, mutateErr := policies.Mutate(t.Context(), "acme", mutation, func(document *tenantPolicyDocument) error {
			close(publicationEntered)
			<-releasePublication
			now := time.Now().UTC()
			document.Rules = append(document.Rules, tenantRule{
				ID: "finance_scope", Version: 1, Name: "Finance scope", Source: ruleSourceManual,
				Status: ruleStatusDraft, ConfiguredAction: ruleActionMonitor, Severity: "medium",
				Conditions: ruleConditions{Roles: []string{"finance"}},
				Exceptions: ruleConditions{Roles: []string{"engineering"}},
				CreatedAt:  now, UpdatedAt: now,
			})
			return nil
		})
		publicationDone <- mutateErr
	}()
	<-publicationEntered

	deleteDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		server.handleDeleteRole(response, httptest.NewRequest(http.MethodDelete, "/api/admin/roles/finance?tenant_id=acme", nil), "finance")
		deleteDone <- response
	}()
	select {
	case response := <-deleteDone:
		t.Fatalf("role deletion escaped an in-flight publication: status=%d body=%s", response.Code, response.Body.String())
	case <-time.After(50 * time.Millisecond):
	}

	close(releasePublication)
	if err := <-publicationDone; err != nil {
		t.Fatalf("publish first role reference: %v", err)
	}
	deleted := <-deleteDone
	if deleted.Code != http.StatusConflict || !strings.Contains(deleted.Body.String(), "role_referenced_by_policy") {
		t.Fatalf("delete referenced role status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	for _, roleName := range []string{"finance", "engineering"} {
		referenced, err := policies.RoleReferenced(t.Context(), "acme", roleName)
		if err != nil || !referenced {
			t.Fatalf("RoleReferenced(%q) = (%t, %v)", roleName, referenced, err)
		}
	}
	head, err := policies.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	removeFromHead := testPolicyMutation(head.Revision, "catalog-role-history-only", "policy.rollback")
	if _, _, err := policies.Mutate(t.Context(), "acme", removeFromHead, func(document *tenantPolicyDocument) error {
		document.Rules = []tenantRule{}
		return nil
	}); err != nil {
		t.Fatalf("remove role reference from current head: %v", err)
	}

	// Simulate a legacy deployment that deleted the role before this guard was
	// installed. Recreating the same semantic identity, even with new casing,
	// must not retarget immutable history to a different role.
	roles.mu.Lock()
	roles.tenantRoles["acme"] = []policy.Role{{Name: "engineering"}}
	roles.mu.Unlock()
	body, err := json.Marshal(adminRoleDTO{Name: "FINANCE"})
	if err != nil {
		t.Fatal(err)
	}
	createResponse := httptest.NewRecorder()
	server.handleCreateRole(createResponse, httptest.NewRequest(http.MethodPost, "/api/admin/roles?tenant_id=acme", bytes.NewReader(body)))
	if createResponse.Code != http.StatusConflict || !strings.Contains(createResponse.Body.String(), "role_referenced_by_policy") {
		t.Fatalf("recreate historical role status=%d body=%s", createResponse.Code, createResponse.Body.String())
	}
}

func TestCommitValidationRejectsUnknownCatalogReferences(t *testing.T) {
	tools := NewToolsStore()
	roles := &roleManager{tenantRoles: map[string][]policy.Role{"acme": {{Name: "engineering"}}}}
	policies := NewPolicyLifecycleStore()
	policies.BindReferenceCatalogs(tools, roles)
	initial, err := policies.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		key   string
		apply func(*tenantPolicyDocument)
	}{
		{
			name: "application", key: "catalog-missing-application",
			apply: func(document *tenantPolicyDocument) {
				document.ApplicationIntents["missing-application"] = applicationpolicy.IntentAllow
			},
		},
		{
			name: "role", key: "catalog-missing-role",
			apply: func(document *tenantPolicyDocument) {
				now := time.Now().UTC()
				document.Rules = append(document.Rules, tenantRule{
					ID: "missing_role", Version: 1, Name: "Missing role", Source: ruleSourceManual,
					Status: ruleStatusDraft, ConfiguredAction: ruleActionMonitor, Severity: "medium",
					Conditions: ruleConditions{Roles: []string{"missing-role"}}, CreatedAt: now, UpdatedAt: now,
				})
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutation := testPolicyMutation(initial.Revision, tc.key, "policy.rule_create")
			_, _, err := policies.Mutate(t.Context(), "acme", mutation, func(document *tenantPolicyDocument) error {
				tc.apply(document)
				return nil
			})
			if !errors.Is(err, errInvalidPolicyMutation) {
				t.Fatalf("unknown %s reference error = %v", tc.name, err)
			}
			snapshot, snapshotErr := policies.Snapshot(t.Context(), "acme")
			if snapshotErr != nil || snapshot.Revision != initial.Revision {
				t.Fatalf("failed publication changed head: revision=%d err=%v", snapshot.Revision, snapshotErr)
			}
		})
	}
}

func TestRoleResetCannotRemoveHistoricallyReferencedIdentity(t *testing.T) {
	roles := &roleManager{
		tenantRoles: map[string][]policy.Role{"acme": {{Name: "legacy-custom"}, {Name: "engineering"}}},
		cat:         &catalog.Catalog{},
	}
	policies := NewPolicyLifecycleStore()
	tools := NewToolsStore()
	policies.BindReferenceCatalogs(tools, roles)
	server := &demoServer{rt: &demoRuntime{policyStore: policies, toolsStore: tools, roleMgr: roles}}

	initial, err := policies.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	addReference := testPolicyMutation(initial.Revision, "catalog-reset-role-reference", "policy.rule_create")
	referenced, _, err := policies.Mutate(t.Context(), "acme", addReference, func(document *tenantPolicyDocument) error {
		document.Rules = append(document.Rules, tenantRule{
			ID: "legacy_scope", Version: 1, Name: "Legacy scope", Source: ruleSourceManual,
			Status: ruleStatusDraft, ConfiguredAction: ruleActionMonitor, Severity: "medium",
			Conditions: ruleConditions{Roles: []string{"legacy-custom"}}, CreatedAt: now, UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	removeFromHead := testPolicyMutation(referenced.Revision, "catalog-reset-history-only", "policy.rollback")
	if _, _, err := policies.Mutate(t.Context(), "acme", removeFromHead, func(document *tenantPolicyDocument) error {
		document.Rules = []tenantRule{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	response := httptest.NewRecorder()
	server.handleAdminReset(response, httptest.NewRequest(http.MethodPost, "/api/admin/reset?tenant_id=acme", nil))
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "role_referenced_by_policy") {
		t.Fatalf("reset historical role status=%d body=%s", response.Code, response.Body.String())
	}
	roles.mu.RLock()
	defer roles.mu.RUnlock()
	found := false
	for _, role := range roles.getRolesForTenant("acme") {
		found = found || role.Name == "legacy-custom"
	}
	if !found {
		t.Fatal("reset removed the historically referenced role")
	}
}
