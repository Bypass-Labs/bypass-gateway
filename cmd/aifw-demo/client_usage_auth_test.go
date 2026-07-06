package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newClientUsageAuthTestServer(t *testing.T) (*demoServer, *OrgRecord) {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	reg := NewOrgRegistry()
	rec := &OrgRecord{
		TenantID:    "tenant-a",
		AppID:       "app-a",
		AdminEmail:  "admin@example.com",
		SSOProvider: "none",
		CreatedAt:   time.Now(),
	}
	if err := reg.Create(rec); err != nil {
		t.Fatal(err)
	}
	return &demoServer{rt: &demoRuntime{
		orgRegistry:  reg,
		orgSigner:    signer,
		refreshStore: NewRefreshStore(),
		fleetStore:   NewFleetStore(),
	}}, rec
}

func TestClientUsageRequiresBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	body := `{"app_id":"app-a","device_id":"dev-1","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleClientUsage(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestClientUsageRejectsWrongTenantBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", "tenant-b", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"app_id":"app-a","device_id":"dev-1","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.handleClientUsage(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestClientUsageAcceptsTenantBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", rec.TenantID, []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"app_id":"app-a","device_id":"dev-1","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientUsage(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	events := s.rt.fleetStore.RecentActivity(rec.TenantID, 10)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
}

func TestClientEnrollRateLimitsAppIDGuessing(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	s.rt.enrollLimiter = newIPRateLimiter(1, time.Now)
	body := `{"app_id":"wrong-app","device":{"hostname":"h","os":"linux","username":"u"}}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.10:12345"
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("first status = %d, want %d", res.Code, http.StatusUnauthorized)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.10:12345"
	res = httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want %d body=%s", res.Code, http.StatusTooManyRequests, res.Body.String())
	}
}

func TestClientPoliciesRequiresBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a", nil)
	res := httptest.NewRecorder()
	s.handleClientPolicies(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestClientPoliciesRejectsWrongTenantBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", "tenant-b", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientPolicies(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestClientPoliciesAcceptsTenantBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", rec.TenantID, []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientPolicies(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}

func TestSensorBundleRequiresBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id=app-a", nil)
	res := httptest.NewRecorder()
	s.handleSensorBundle(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestSensorBundleRejectsWrongTenantBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", "tenant-b", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id=app-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleSensorBundle(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestSensorBundleAcceptsTenantBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	s.rt.roleMgr = &roleManager{}
	token, err := s.rt.orgSigner.Sign("user@example.com", rec.TenantID, []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id=app-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleSensorBundle(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}
