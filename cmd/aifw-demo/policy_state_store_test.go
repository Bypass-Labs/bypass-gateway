package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
)

type policyOrgRowScanner struct {
	policyYAML []byte
}

func (s policyOrgRowScanner) Scan(dest ...any) error {
	if len(dest) != 16 {
		return fmt.Errorf("scan destination count = %d, want 16", len(dest))
	}
	*(dest[0].(*string)) = "acme"
	*(dest[1].(*string)) = "app-acme"
	*(dest[2].(*string)) = "admin@example.com"
	*(dest[3].(*string)) = authSourceLegacy
	*(dest[4].(*string)) = "none"
	*(dest[5].(*sql.NullString)) = sql.NullString{}
	*(dest[6].(*[]byte)) = []byte(`[]`)
	*(dest[7].(*[]byte)) = s.policyYAML
	*(dest[8].(*time.Time)) = time.Unix(1700000000, 0).UTC()
	*(dest[9].(*string)) = orgLifecycleActive
	*(dest[10].(*int64)) = 1
	*(dest[11].(*time.Time)) = time.Unix(0, 0).UTC()
	*(dest[12].(*sql.NullTime)) = sql.NullTime{}
	*(dest[13].(*[]byte)) = nil
	*(dest[14].(*sql.NullString)) = sql.NullString{}
	*(dest[15].(*sql.NullTime)) = sql.NullTime{}
	return nil
}

type failingRoleStateStore struct {
	calls int
}

func (s *failingRoleStateStore) SaveRoleState(context.Context, string, []policy.Role) error {
	s.calls++
	return fmt.Errorf("%w: database unavailable", errRoleStatePersistence)
}

func newPolicyStateTestRoleManager(t *testing.T, store roleStateStore) *roleManager {
	t.Helper()
	f, err := os.Open("../../configs/demo/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cat, err := catalog.Load(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	return &roleManager{cat: cat, stateStore: store}
}

func tenantRoleSnapshot(rm *roleManager, tenantID string) []policy.Role {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return append([]policy.Role(nil), rm.getRolesForTenant(tenantID)...)
}

func TestProvisionedRoleStateSurvivesManagerRestart(t *testing.T) {
	ctx := context.Background()
	registry := NewOrgRegistry()
	initial := tenantRolesForEnforcementMode("monitor")
	if err := registry.Create(&OrgRecord{
		TenantID: "acme", AppID: "app-acme", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none", PolicyRoles: initial,
	}); err != nil {
		t.Fatal(err)
	}
	store := &orgRegistryRoleStateStore{registry: registry}
	rm := newPolicyStateTestRoleManager(t, store)
	orgs, err := registry.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	if err := hydrateRoleManagerFromOrgs(ctx, rm, orgs); err != nil {
		t.Fatal(err)
	}
	if pe := rm.policyEngineForTenant("acme"); pe == nil {
		t.Fatal("hydrated tenant has no compiled policy engine")
	}

	edited := tenantRoleSnapshot(rm, "acme")
	edited[0].Perms.Budgets.TokensPerDay = 4242
	rm.mu.Lock()
	err = rm.applyTenantRolesLocked(ctx, "acme", edited)
	rm.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	editedEngine := rm.policyEngineForTenant("acme")
	editedRole, ok := editedEngine.ResolveRole(edited[0].Name)
	if !ok || editedRole.Perms.Budgets.TokensPerDay != 4242 {
		t.Fatalf("published tenant engine role=%+v found=%v", editedRole, ok)
	}

	blocked := tenantRoleSnapshot(rm, "acme")
	for i := range blocked {
		blocked[i].Perms.Mode = tenant.ModeBlock
	}
	rm.mu.Lock()
	err = rm.applyTenantRolesLocked(ctx, "acme", blocked)
	rm.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	// Reconstruct the manager from the registry, matching process restart wiring.
	restarted := newPolicyStateTestRoleManager(t, store)
	orgs, err = registry.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	if err := hydrateRoleManagerFromOrgs(ctx, restarted, orgs); err != nil {
		t.Fatal(err)
	}
	if pe := restarted.policyEngineForTenant("acme"); pe == nil {
		t.Fatal("restarted tenant has no compiled policy engine")
	}
	restored := tenantRoleSnapshot(restarted, "acme")
	if len(restored) != len(initial) {
		t.Fatalf("restored role count = %d, want %d", len(restored), len(initial))
	}
	if restored[0].Perms.Budgets.TokensPerDay != 4242 {
		t.Fatalf("restored tokens/day = %d, want 4242", restored[0].Perms.Budgets.TokensPerDay)
	}
	for _, role := range restored {
		if role.Perms.Mode != tenant.ModeBlock {
			t.Fatalf("restored role %q mode = %q, want block", role.Name, role.Perms.Mode)
		}
	}
}

func TestScanOrgRowRestoresPolicyRoles(t *testing.T) {
	roles := tenantRolesForEnforcementMode("blocklist")
	raw, err := encodePolicyRoles("acme", roles)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := scanOrgRow(policyOrgRowScanner{policyYAML: raw})
	if err != nil {
		t.Fatal(err)
	}
	if rec.TenantID != "acme" || len(rec.PolicyRoles) != len(roles) {
		t.Fatalf("scanned org = tenant %q roles %d, want acme/%d", rec.TenantID, len(rec.PolicyRoles), len(roles))
	}
	for _, role := range rec.PolicyRoles {
		if role.Perms.Mode != tenant.ModeBlock {
			t.Fatalf("scanned role %q mode = %q, want block", role.Name, role.Perms.Mode)
		}
	}
}

func TestOrgProvisionPersistsInitialEnforcementMode(t *testing.T) {
	srv := newOrgProvisionAuthTestServer(t)
	srv.rt.roleMgr = newPolicyStateTestRoleManager(t, &orgRegistryRoleStateStore{registry: srv.rt.orgRegistry})
	token, err := srv.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"tenant_slug":"Acme Bank","admin_email":"admin@example.com","sso_provider":"none","enforcement_mode":"blocklist"}`
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	srv.handleOrgProvision(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	rec, ok := srv.rt.orgRegistry.GetByTenant("acme-bank")
	if !ok || len(rec.PolicyRoles) == 0 {
		t.Fatalf("persisted org policy roles = %#v, found=%v", rec, ok)
	}
	for _, role := range rec.PolicyRoles {
		if role.Perms.Mode != tenant.ModeBlock {
			t.Fatalf("persisted onboarding role %q mode = %q, want block", role.Name, role.Perms.Mode)
		}
	}
	engine := srv.rt.roleMgr.policyEngineForTenant("acme-bank")
	if engine == nil {
		t.Fatal("onboarding did not publish the provisioned tenant policy engine")
	}
	if role, ok := engine.ResolveRole("it"); !ok || role.Perms.Mode != tenant.ModeBlock {
		t.Fatalf("published onboarding role = %+v found=%v, want it/block", role, ok)
	}
}

func TestRoleStateFailureDoesNotPublishAndInvalidPolicyDoesNotPersist(t *testing.T) {
	ctx := context.Background()
	store := &failingRoleStateStore{}
	rm := newPolicyStateTestRoleManager(t, store)
	rm.mu.Lock()
	err := rm.hydrateTenantRolesLocked(ctx, "acme", defaultTenantRoles())
	rm.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	initialEngine := rm.policyEngineForTenant("acme")

	candidate := tenantRoleSnapshot(rm, "acme")
	for i := range candidate {
		candidate[i].Perms.Mode = tenant.ModeBlock
	}
	rm.mu.Lock()
	err = rm.applyTenantRolesLocked(ctx, "acme", candidate)
	rm.mu.Unlock()
	if !errors.Is(err, errRoleStatePersistence) {
		t.Fatalf("persistence error = %v, want errRoleStatePersistence", err)
	}
	if store.calls != 1 {
		t.Fatalf("store calls = %d, want 1", store.calls)
	}
	for _, role := range tenantRoleSnapshot(rm, "acme") {
		if role.Perms.Mode != tenant.ModeMonitor {
			t.Fatalf("role %q was published after failed save: mode=%q", role.Name, role.Perms.Mode)
		}
	}
	if rm.policyEngineForTenant("acme") != initialEngine {
		t.Fatal("failed persistence published a replacement tenant engine")
	}

	bad := tenantRoleSnapshot(rm, "acme")
	bad[0].Perms.Models.Allow = []string{"model-not-in-catalog"}
	rm.mu.Lock()
	err = rm.applyTenantRolesLocked(ctx, "acme", bad)
	rm.mu.Unlock()
	if err == nil || errors.Is(err, errRoleStatePersistence) {
		t.Fatalf("invalid policy error = %v, want compile error", err)
	}
	if store.calls != 1 {
		t.Fatalf("invalid policy reached store: calls=%d, want 1", store.calls)
	}
}

func TestEnforcementModePersistenceFailureReturnsServerError(t *testing.T) {
	store := &failingRoleStateStore{}
	rm := newPolicyStateTestRoleManager(t, store)
	rm.mu.Lock()
	err := rm.hydrateTenantRolesLocked(context.Background(), "acme", defaultTenantRoles())
	rm.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	srv := &demoServer{rt: &demoRuntime{roleMgr: rm}}

	req := httptest.NewRequest(http.MethodPut, "/api/admin/enforcement-mode?tenant_id=acme", strings.NewReader(`{"mode":"block"}`))
	res := httptest.NewRecorder()
	srv.handleAdminEnforcementMode(res, req)
	if res.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusInternalServerError, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), "failed to persist policy state") {
		t.Fatalf("unexpected response body: %q", res.Body.String())
	}
	for _, role := range tenantRoleSnapshot(rm, "acme") {
		if role.Perms.Mode != tenant.ModeMonitor {
			t.Fatalf("role %q was published after failed endpoint save: mode=%q", role.Name, role.Perms.Mode)
		}
	}
}
