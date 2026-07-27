package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/tenant"
)

func newOrgProvisionAuthTestServer(t *testing.T) *demoServer {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	tStore, err := tenant.NewMemoryStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &demoServer{rt: &demoRuntime{
		tStore:      tStore,
		logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		orgRegistry: NewOrgRegistry(),
		orgSigner:   signer,
		roleMgr:     &roleManager{},
	}}
}

func orgProvisionBody() string {
	return `{"tenant_slug":"Acme Bank","admin_email":"admin@example.com","sso_provider":"none","enforcement_mode":"monitor"}`
}

func orgProvisionBodyForEmailAndSlug(email, slug string) string {
	return `{"tenant_slug":"` + slug + `","admin_email":"` + email + `","sso_provider":"none","enforcement_mode":"monitor"}`
}

func TestAuthOnboardingUserReturnsVerifiedGatewayIdentity(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("Admin@Example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/org/lookup?email=admin@example.com", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	identity, err := s.authOnboardingUser(req)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Email != "admin@example.com" || identity.TenantID != "tenant-a" || !identity.Gateway {
		t.Fatalf("identity = %#v", identity)
	}
}

func TestOrgProvisionRequiresAuthorization(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	res := httptest.NewRecorder()

	s.handleOrgProvision(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
	}
	if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); ok {
		t.Fatal("tenant was provisioned without authorization")
	}
}

func TestOrgProvisionRejectsInvalidToken(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer not-a-real-token")
	res := httptest.NewRecorder()

	s.handleOrgProvision(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
	}
	if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); ok {
		t.Fatal("tenant was provisioned with an invalid token")
	}
}

// Self-service onboarding: any user with a valid login (here a non-admin
// gateway token, as the Gmail/Firebase path would be) may create an org.
func TestOrgProvisionAcceptsAuthenticatedUser(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()

	s.handleOrgProvision(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); !ok {
		t.Fatal("tenant should be provisioned by an authenticated user")
	}
}

func TestOrgProvisionPersistsAdministratorAuthenticationSource(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	s.rt.nativeSignup = true
	token, err := s.rt.orgSigner.SignForAuthSource("admin@example.com", unassignedTenant, []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleOrgProvision(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	rec, ok := s.rt.orgRegistry.GetByTenant("acme-bank")
	if !ok || rec.AdminAuthSource != authSourceNative {
		t.Fatalf("organization source = %q, want native", rec.AdminAuthSource)
	}
	var body map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	issued, _ := body["token"].(string)
	claims, err := s.rt.orgSigner.VerifyJWT(issued)
	if err != nil {
		t.Fatal(err)
	}
	if claims["auth_source"] != authSourceNative {
		t.Fatalf("issued auth_source = %v, want native", claims["auth_source"])
	}
}

func TestOrgProvisionQuarantinesUnassignedNativeAccountWhenSignupIsDisabled(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	token, err := s.rt.orgSigner.SignForAuthSource("admin@example.com", unassignedTenant, []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleOrgProvision(res, req)

	if res.Code != http.StatusForbidden || !strings.Contains(res.Body.String(), "native accounts is disabled") {
		t.Fatalf("status=%d body=%s, want an actionable 403", res.Code, res.Body.String())
	}
	if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); ok {
		t.Fatal("quarantined native account provisioned an organization")
	}
}

func TestOrgProvisionRejectsUnavailableSSOProviders(t *testing.T) {
	for _, provider := range []string{"okta", "google", "generic"} {
		t.Run(provider, func(t *testing.T) {
			s := newOrgProvisionAuthTestServer(t)
			token, err := s.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
			if err != nil {
				t.Fatal(err)
			}
			body := `{"tenant_slug":"Acme Bank","admin_email":"admin@example.com","sso_provider":"` + provider + `","enforcement_mode":"monitor"}`
			req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()

			s.handleOrgProvision(res, req)

			if res.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnprocessableEntity, res.Body.String())
			}
			if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); ok {
				t.Fatal("unavailable SSO provider created an organization")
			}
		})
	}
}

func TestOrgProvisionRejectsMismatchedAdminEmail(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()

	s.handleOrgProvision(res, req)

	if res.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusForbidden, res.Body.String())
	}
	if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); ok {
		t.Fatal("tenant was provisioned for an email other than the authenticated identity")
	}
}

func TestOrgProvisionAcceptsAdminGatewayToken(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("admin@example.com", "admin", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()

	s.handleOrgProvision(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); !ok {
		t.Fatal("tenant was not provisioned with an admin token")
	}
}

func TestOrgProvisionIsCreateOnly(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}

	provision := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		s.handleOrgProvision(res, req)
		return res
	}

	first := provision()
	if first.Code != http.StatusOK {
		t.Fatalf("first status = %d body=%s", first.Code, first.Body.String())
	}
	before, ok := s.rt.orgRegistry.GetByTenant("acme-bank")
	if !ok {
		t.Fatal("first provisioning did not create org")
	}
	second := provision()
	if second.Code != http.StatusOK {
		t.Fatalf("second status = %d, want %d body=%s", second.Code, http.StatusOK, second.Body.String())
	}
	after, ok := s.rt.orgRegistry.GetByTenant("acme-bank")
	if !ok {
		t.Fatal("org disappeared after duplicate provisioning")
	}
	if after.AppID != before.AppID || after.AdminEmail != before.AdminEmail || !after.CreatedAt.Equal(before.CreatedAt) {
		t.Fatalf("duplicate provisioning replaced org: before=%+v after=%+v", before, after)
	}
	var body map[string]any
	if err := json.Unmarshal(second.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["tenant_id"] != before.TenantID || body["app_id"] != before.AppID {
		t.Fatalf("retry body = %#v, want existing tenant/app", body)
	}
}

func TestOrgProvisionRecoveryRequiresMatchingRuntimeTenant(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	rec := &OrgRecord{
		TenantID: "acme-bank", AppID: "wcf_recovery_secret", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none", CreatedAt: time.Now(),
	}
	if err := s.rt.orgRegistry.Create(rec); err != nil {
		t.Fatal(err)
	}
	conflicting := buildTenantFromOrgRecord(&OrgRecord{
		TenantID:    rec.TenantID,
		AdminEmail:  "other-admin@example.com",
		SSOProvider: "entra",
		EntraTenant: "11111111-1111-1111-1111-111111111111",
	})
	if err := s.rt.tStore.Upsert(conflicting); err != nil {
		t.Fatal(err)
	}

	token, err := s.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleOrgProvision(res, req)

	if res.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusInternalServerError, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), "failed to recover existing organization") {
		t.Fatalf("body = %s, want recovery failure", res.Body.String())
	}
	current, err := s.rt.tStore.Get(context.Background(), rec.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	if current != conflicting {
		t.Fatalf("recovery replaced conflicting runtime tenant: got=%+v want=%+v", current, conflicting)
	}
	stored, ok := s.rt.orgRegistry.GetByTenant(rec.TenantID)
	if !ok {
		t.Fatal("durable organization disappeared during recovery")
	}
	if stored.AppID != rec.AppID || stored.AdminEmail != rec.AdminEmail || stored.SSOProvider != rec.SSOProvider {
		t.Fatalf("durable organization mutated during recovery: got=%+v want=%+v", stored, rec)
	}
}

func TestOrgProvisionAllocatesDistinctTenantIDsForSameDisplayName(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	tests := []struct {
		email string
		token string
	}{
		{email: "first-admin@example.com"},
		{email: "second-admin@example.com"},
	}
	for i := range tests {
		token, err := s.rt.orgSigner.Sign(tests[i].email, "tenant-a", []string{"user"})
		if err != nil {
			t.Fatal(err)
		}
		tests[i].token = token
	}

	tenantIDs := make(map[string]string, len(tests))
	for _, tc := range tests {
		req := httptest.NewRequest(http.MethodPost, "/api/org/provision",
			strings.NewReader(orgProvisionBodyForEmailAndSlug(tc.email, "Acme Bank")))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		res := httptest.NewRecorder()
		s.handleOrgProvision(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("provision %s status = %d, want %d body=%s", tc.email, res.Code, http.StatusOK, res.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		tenantID, _ := body["tenant_id"].(string)
		if tenantID == "" {
			t.Fatalf("tenant_id missing from response body=%s", res.Body.String())
		}
		tenantIDs[tc.email] = tenantID
	}

	if tenantIDs[tests[0].email] == tenantIDs[tests[1].email] {
		t.Fatalf("same tenant allocated twice: %+v", tenantIDs)
	}
	for email, tenantID := range tenantIDs {
		rec, ok := s.rt.orgRegistry.GetByTenant(tenantID)
		if !ok || rec.AdminEmail != email {
			t.Fatalf("stored org for %s = (%+v, %v), want tenant %q", email, rec, ok, tenantID)
		}
	}
}

func TestOrgProvisionAllocatesAroundExistingTenantWithoutRegistryRow(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	existing := buildTenantFromOrgRecord(&OrgRecord{
		TenantID: "acme-bank", AdminEmail: "original@example.com", SSOProvider: "none",
	})
	if err := s.rt.tStore.Upsert(existing); err != nil {
		t.Fatal(err)
	}
	token, err := s.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(orgProvisionBody()))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleOrgProvision(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	got, err := s.rt.tStore.Get(req.Context(), "acme-bank")
	if err != nil {
		t.Fatal(err)
	}
	if got != existing {
		t.Fatal("existing tenant was replaced")
	}
	if _, ok := s.rt.orgRegistry.GetByTenant("acme-bank"); ok {
		t.Fatal("conflicting provisioning created an org registry row")
	}
	var body map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if tenantID, _ := body["tenant_id"].(string); tenantID == "" || tenantID == "acme-bank" {
		t.Fatalf("allocated tenant_id = %q, want a collision-safe tenant", tenantID)
	}
}

func TestPublishProvisionedOrgRuntimeDoesNotReplaceTenantCreatedAfterAvailabilityCheck(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	rec := &OrgRecord{
		TenantID:        "acme-bank",
		AppID:           "wcf_provision_secret",
		AdminEmail:      "admin@example.com",
		AdminAuthSource: authSourceBuiltin,
		SSOProvider:     "none",
		CreatedAt:       time.Now(),
	}

	if err := s.ensureProvisionTenantIDAvailable(context.Background(), rec.TenantID); err != nil {
		t.Fatalf("availability check error = %v", err)
	}
	if err := s.rt.orgRegistry.Create(rec); err != nil {
		t.Fatal(err)
	}

	existing := buildTenantFromOrgRecord(&OrgRecord{
		TenantID:    rec.TenantID,
		AdminEmail:  "other-admin@example.com",
		SSOProvider: "entra",
		EntraTenant: "11111111-1111-1111-1111-111111111111",
	})
	if err := s.rt.tStore.Upsert(existing); err != nil {
		t.Fatal(err)
	}

	err := s.publishProvisionedOrgRuntime(context.Background(), rec)
	if !errors.Is(err, tenant.ErrDuplicateTenant) {
		t.Fatalf("publish error = %v, want %v", err, tenant.ErrDuplicateTenant)
	}

	got, lookupErr := s.rt.tStore.Get(context.Background(), rec.TenantID)
	if lookupErr != nil {
		t.Fatal(lookupErr)
	}
	if got != existing {
		t.Fatalf("runtime tenant was replaced: got=%+v want=%+v", got, existing)
	}

	stored, ok := s.rt.orgRegistry.GetByTenant(rec.TenantID)
	if !ok {
		t.Fatal("durable org record disappeared")
	}
	if stored.AppID != rec.AppID || stored.AdminEmail != rec.AdminEmail {
		t.Fatalf("durable org mutated: got=%+v want tenant=%q app=%q admin=%q", stored, rec.TenantID, rec.AppID, rec.AdminEmail)
	}
}

func TestOrgLookupRequiresAndBindsIdentityWithoutDisclosingAppID(t *testing.T) {
	s := newOrgProvisionAuthTestServer(t)
	rec := &OrgRecord{
		TenantID: "tenant-a", AppID: "wcf_secret", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none", CreatedAt: time.Now(),
	}
	if err := s.rt.orgRegistry.Create(rec); err != nil {
		t.Fatal(err)
	}
	token, err := s.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		email string
		token string
		want  int
	}{
		{name: "missing bearer", email: "admin@example.com", want: http.StatusUnauthorized},
		{name: "different email", email: "other@example.com", token: token, want: http.StatusForbidden},
		{name: "own email", email: "ADMIN@example.com", token: token, want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/org/lookup?email="+tt.email, nil)
			if tt.token != "" {
				req.Header.Set("Authorization", "Bearer "+tt.token)
			}
			res := httptest.NewRecorder()
			s.handleOrgLookup(res, req)
			if res.Code != tt.want {
				t.Fatalf("status = %d, want %d body=%s", res.Code, tt.want, res.Body.String())
			}
			if strings.Contains(res.Body.String(), "app_id") || strings.Contains(res.Body.String(), rec.AppID) {
				t.Fatalf("lookup disclosed App ID: %s", res.Body.String())
			}
		})
	}
}
