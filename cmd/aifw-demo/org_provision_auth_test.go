package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
	token, err := s.rt.orgSigner.Sign("user@example.com", "tenant-a", []string{"user"})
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
