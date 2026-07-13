package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/controlplane"
)

func newControlPlaneTestServer(t *testing.T) (*demoServer, *OrgTokenSigner) {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	registry := NewOrgRegistry()
	if err := registry.Create(&OrgRecord{
		TenantID: "acme", AppID: "wcf_acme", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none",
	}); err != nil {
		t.Fatal(err)
	}
	rt := &demoRuntime{
		orgSigner:   signer,
		orgRegistry: registry,
		roleMgr:     &roleManager{roles: defaultTenantRoles()},
	}
	srv, err := newDemoServer("127.0.0.1:0", rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.lis.Close() })
	return srv, signer
}

func signControlPlaneToken(t *testing.T, signer *OrgTokenSigner, tenant string, roles ...string) string {
	t.Helper()
	token, err := signer.Sign("admin@example.com", tenant, roles)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestControlPlaneAuth_ProtectsEverySensitiveRouteClass(t *testing.T) {
	srv, _ := newControlPlaneTestServer(t)
	tests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/admin/managed-rules", ""},
		{http.MethodPost, "/api/setup/start", `{"tenant":"meridian"}`},
		{http.MethodPost, "/api/dashboard/report/generate", `{"tenant":"meridian"}`},
		{http.MethodPost, "/api/dashboard/gdpr/erase", `{"tenant":"meridian"}`},
		{http.MethodPost, "/api/upstream-mode", `{"mode":"scripted"}`},
		{http.MethodPost, "/api/validate-token", `{"provider":"unknown","key":"x"}`},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.path, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
			}
			if res.Header().Get("WWW-Authenticate") == "" {
				t.Fatal("missing WWW-Authenticate header")
			}
		})
	}
}

func TestControlPlaneAuth_RoleAndTenantIsolation(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	admin := signControlPlaneToken(t, signer, "acme", "admin")
	viewer := signControlPlaneToken(t, signer, "acme", "viewer")
	unregistered := signControlPlaneToken(t, signer, "globex", "admin")

	tests := []struct {
		name  string
		path  string
		token string
		want  int
	}{
		{name: "non admin", path: "/api/admin/roles?tenant_id=acme", token: viewer, want: http.StatusForbidden},
		{name: "unregistered tenant admin", path: "/api/admin/roles?tenant_id=globex", token: unregistered, want: http.StatusForbidden},
		{name: "wrong tenant", path: "/api/admin/roles?tenant_id=globex", token: admin, want: http.StatusForbidden},
		{name: "implicit meridian is not acme", path: "/api/admin/roles", token: admin, want: http.StatusForbidden},
		{name: "implicit policy tenant is not acme", path: "/api/admin/policies", token: admin, want: http.StatusForbidden},
		{name: "own tenant", path: "/api/admin/roles?tenant_id=acme", token: admin, want: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			req.Header.Set("Authorization", "Bearer "+tt.token)
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != tt.want {
				t.Fatalf("status = %d, want %d body=%s", res.Code, tt.want, res.Body.String())
			}
		})
	}
}

func TestAuthSessionReturnsOnlyAuthorizedWorkspaceContext(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	admin := signControlPlaneToken(t, signer, "acme", "admin")
	demoAdmin := signControlPlaneToken(t, signer, "meridian", "admin")
	viewer := signControlPlaneToken(t, signer, "acme", "viewer")

	tests := []struct {
		name   string
		method string
		token  string
		want   int
		tenant string
		demo   bool
	}{
		{name: "method", method: http.MethodPost, want: http.StatusMethodNotAllowed},
		{name: "anonymous", method: http.MethodGet, want: http.StatusUnauthorized},
		{name: "non admin", method: http.MethodGet, token: viewer, want: http.StatusForbidden},
		{name: "production admin", method: http.MethodGet, token: admin, want: http.StatusOK, tenant: "acme"},
		{name: "demo admin", method: http.MethodGet, token: demoAdmin, want: http.StatusOK, tenant: "meridian", demo: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "/api/auth/session", nil)
			if tt.token != "" {
				req.Header.Set("Authorization", "Bearer "+tt.token)
			}
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != tt.want {
				t.Fatalf("status = %d, want %d body=%s", res.Code, tt.want, res.Body.String())
			}
			if got := res.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if tt.want == http.StatusUnauthorized && res.Header().Get("WWW-Authenticate") == "" {
				t.Fatal("missing WWW-Authenticate header")
			}
			if tt.want != http.StatusOK {
				return
			}
			var body struct {
				TenantID string `json:"tenant_id"`
				Demo     bool   `json:"demo"`
			}
			if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.TenantID != tt.tenant || body.Demo != tt.demo {
				t.Fatalf("body = %#v, want tenant=%q demo=%t", body, tt.tenant, tt.demo)
			}
		})
	}
}

func TestControlPlaneAuth_AssistantAndPolicyRequireAuthorizedTenant(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	token := signControlPlaneToken(t, signer, "acme", "admin")

	for _, tc := range []struct {
		name   string
		method string
		path   string
		call   func(http.ResponseWriter, *http.Request)
	}{
		{name: "assistant", method: http.MethodPost, path: "/api/admin/ai-suggest", call: srv.handleAdminAISuggest},
		{name: "policy", method: http.MethodGet, path: "/api/admin/opa-policy", call: srv.handleAdminOPAPolicy},
	} {
		t.Run(tc.name+" rejects missing tenant", func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"message":"help"}`))
			res := httptest.NewRecorder()
			tc.call(res, req)
			if res.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusBadRequest, res.Body.String())
			}
		})
	}

	handler := srv.withControlPlaneAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name string
		path string
		want int
	}{
		{name: "own tenant", path: "/api/admin/ai-suggest?tenant_id=acme", want: http.StatusNoContent},
		{name: "wrong tenant", path: "/api/admin/ai-suggest?tenant_id=globex", want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{"message":"help"}`))
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != tc.want {
				t.Fatalf("status = %d, want %d body=%s", res.Code, tc.want, res.Body.String())
			}
		})
	}
}

func TestControlPlaneAuth_AdminRoleMustMatchProvisionedAdmin(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	attacker, err := signer.Sign("attacker@example.com", "acme", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id=acme", nil)
	req.Header.Set("Authorization", "Bearer "+attacker)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusForbidden, res.Body.String())
	}
}

func TestControlPlaneAuth_AdminProviderMustMatchProvisionedSource(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	providerConfused, err := signer.SignForAuthSource("admin@example.com", "acme", []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id=acme", nil)
	req.Header.Set("Authorization", "Bearer "+providerConfused)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusForbidden, res.Body.String())
	}
}

func TestControlPlaneAuth_AttachesPrincipalAndChecksBodyTenant(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	token := signControlPlaneToken(t, signer, "acme", "admin")
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := controlplane.PrincipalFromContext(r.Context())
		if !ok || principal.Subject != "admin@example.com" || !principal.AllowsTenant("acme") {
			t.Fatalf("principal = %#v, ok=%v", principal, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handler := srv.withControlPlaneAuth(next)

	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{name: "own body tenant", body: `{"tenant":"acme"}`, want: http.StatusNoContent},
		{name: "wrong body tenant", body: `{"tenant":"globex"}`, want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/setup/start", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != tc.want {
				t.Fatalf("status = %d, want %d body=%s", res.Code, tc.want, res.Body.String())
			}
		})
	}
}

func TestControlPlaneAuth_PublicDashboardAllowlistIsExact(t *testing.T) {
	srv, _ := newControlPlaneTestServer(t)
	handler := srv.withControlPlaneAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	public := []string{
		"/api/dashboard/stats?tenant=meridian",
		"/api/dashboard/decisions?tenant=meridian",
		"/api/dashboard/chain/status?tenant=meridian",
		"/api/dashboard/personas?tenant=meridian",
		"/api/dashboard/feed?tenant=meridian",
		"/api/dashboard/compliance/soc2?tenant=meridian",
	}
	for _, path := range public {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusNoContent {
			t.Errorf("public %s status = %d, want %d", path, res.Code, http.StatusNoContent)
		}
	}

	protected := []string{
		"/api/dashboard/stats?tenant=globex",
		"/api/dashboard/stats?tenant=meridian&tenant=globex",
		"/api/dashboard/compliance/?tenant=meridian",
		"/api/dashboard/report/download/report-id",
		"/api/dashboard/distill?tenant=meridian",
		"/api/dashboard/gdpr/certificates?tenant=meridian",
	}
	for _, path := range protected {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusUnauthorized {
			t.Errorf("protected %s status = %d, want %d", path, res.Code, http.StatusUnauthorized)
		}
	}
}

func TestControlPlaneAuth_ValidAdminCanUseCredentialEndpoint(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	token := signControlPlaneToken(t, signer, "acme", "admin")
	req := httptest.NewRequest(http.MethodPost, "/api/validate-token", strings.NewReader(`{"provider":"unknown","key":"x"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}

func TestControlPlaneAuth_GlobalMutationsCannotBeRelabeledByQuery(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	acme := signControlPlaneToken(t, signer, "acme", "admin")
	req := httptest.NewRequest(http.MethodPost, "/api/upstream-mode?tenant_id=acme", strings.NewReader(`{"mode":"scripted"}`))
	req.Header.Set("Authorization", "Bearer "+acme)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("acme status = %d, want %d body=%s", res.Code, http.StatusForbidden, res.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/api/admin/roles", strings.NewReader(`{"name":"should-not-exist","tenant_id":"acme"}`))
	req.Header.Set("Authorization", "Bearer "+acme)
	res = httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("body relabel status = %d, want %d body=%s", res.Code, http.StatusForbidden, res.Body.String())
	}

	meridian := signControlPlaneToken(t, signer, "meridian", "admin")
	req = httptest.NewRequest(http.MethodPost, "/api/upstream-mode", strings.NewReader(`{"mode":"scripted"}`))
	req.Header.Set("Authorization", "Bearer "+meridian)
	res = httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("meridian status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}

func TestAuthLoginFailsClosedWithoutConfiguredCredentials(t *testing.T) {
	t.Setenv("DEMO_ADMIN_EMAIL", "")
	t.Setenv("DEMO_ADMIN_PASSWORD", "")
	srv, _ := newControlPlaneTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"walter@webcook.ai","password":"walter"}`))
	res := httptest.NewRecorder()
	srv.handleAuthLogin(res, req)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusServiceUnavailable, res.Body.String())
	}
}

func TestAuthLoginConfiguredCredentialsIssueScopedToken(t *testing.T) {
	t.Setenv("DEMO_ADMIN_EMAIL", "Admin@Example.com")
	t.Setenv("DEMO_ADMIN_PASSWORD", "correct horse battery staple")
	srv, signer := newControlPlaneTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"email":"admin@example.com","password":"correct horse battery staple"}`))
	res := httptest.NewRecorder()
	srv.handleAuthLogin(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	var body struct {
		Token    string `json:"token"`
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	claims, err := signer.VerifyJWT(body.Token)
	if err != nil {
		t.Fatal(err)
	}
	if !claimAudienceContains(claims["aud"], "aifw://acme") {
		t.Fatalf("aud = %#v, want aifw://acme", claims["aud"])
	}
	if body.TenantID != "acme" {
		t.Fatalf("tenant_id = %q, want acme", body.TenantID)
	}
}

func TestDemoCORSRestrictsOrigins(t *testing.T) {
	t.Setenv("AIFW_DEMO_CORS_ORIGINS", "")
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := withCORS(next)

	noOrigin := httptest.NewRecorder()
	handler.ServeHTTP(noOrigin, httptest.NewRequest(http.MethodGet, "http://demo.test/x", nil))
	if got := noOrigin.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("no-origin ACAO = %q", got)
	}

	same := httptest.NewRequest(http.MethodGet, "http://demo.test/x", nil)
	same.Header.Set("Origin", "http://demo.test")
	sameRes := httptest.NewRecorder()
	handler.ServeHTTP(sameRes, same)
	if got := sameRes.Header().Get("Access-Control-Allow-Origin"); got != "http://demo.test" {
		t.Fatalf("same-origin ACAO = %q", got)
	}

	blocked := httptest.NewRequest(http.MethodOptions, "http://demo.test/x", nil)
	blocked.Header.Set("Origin", "https://evil.example")
	blockedRes := httptest.NewRecorder()
	handler.ServeHTTP(blockedRes, blocked)
	if blockedRes.Code != http.StatusForbidden {
		t.Fatalf("blocked preflight status = %d, want %d", blockedRes.Code, http.StatusForbidden)
	}

	t.Setenv("AIFW_DEMO_CORS_ORIGINS", "https://console.example")
	configuredHandler := withCORS(next)
	configured := httptest.NewRequest(http.MethodOptions, "http://demo.test/x", nil)
	configured.Header.Set("Origin", "https://console.example")
	configuredRes := httptest.NewRecorder()
	configuredHandler.ServeHTTP(configuredRes, configured)
	if configuredRes.Code != http.StatusNoContent || configuredRes.Header().Get("Access-Control-Allow-Origin") != "https://console.example" {
		t.Fatalf("configured response status=%d headers=%v", configuredRes.Code, configuredRes.Header())
	}

	extensionOrigin := "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	t.Setenv("AIFW_DEMO_CORS_ORIGINS", extensionOrigin)
	extensionHandler := withCORS(next)
	extension := httptest.NewRequest(http.MethodOptions, "http://demo.test/x", nil)
	extension.Header.Set("Origin", extensionOrigin)
	extensionRes := httptest.NewRecorder()
	extensionHandler.ServeHTTP(extensionRes, extension)
	if extensionRes.Code != http.StatusNoContent || extensionRes.Header().Get("Access-Control-Allow-Origin") != extensionOrigin {
		t.Fatalf("extension response status=%d headers=%v", extensionRes.Code, extensionRes.Header())
	}
}

func TestDemoRequestBodyLimit(t *testing.T) {
	called := false
	handler := withRequestLimits(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/test", bytes.NewReader(make([]byte, maxDemoRequestBodyBytes+1)))
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusRequestEntityTooLarge)
	}
	if called {
		t.Fatal("oversized body reached downstream handler")
	}
}

func TestEnrollmentRequestBodyLimitIsStructuredAndCorrelated(t *testing.T) {
	called := false
	handler := withRequestLimits(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(make([]byte, maxDemoRequestBodyBytes+1)))
	req.Header.Set("X-Correlation-ID", "de305d54-75b4-431b-adb2-eb6b9e546014")
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	if res.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("status=%d called=%t, want 413/false", res.Code, called)
	}
	if res.Header().Get("X-Correlation-ID") != "de305d54-75b4-431b-adb2-eb6b9e546014" ||
		!strings.Contains(res.Body.String(), `"code":"request_too_large"`) {
		t.Fatalf("unstructured enrollment limit response: headers=%v body=%s", res.Header(), res.Body.String())
	}
}

func TestDemoServerHasHeaderAndConnectionTimeLimits(t *testing.T) {
	srv, _ := newControlPlaneTestServer(t)
	if srv.http.ReadHeaderTimeout <= 0 || srv.http.ReadTimeout <= 0 || srv.http.IdleTimeout <= 0 {
		t.Fatalf("server timeouts not bounded: header=%s read=%s idle=%s",
			srv.http.ReadHeaderTimeout, srv.http.ReadTimeout, srv.http.IdleTimeout)
	}
	if srv.http.MaxHeaderBytes <= 0 || srv.http.MaxHeaderBytes > 64<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want a positive limit <= 64 KiB", srv.http.MaxHeaderBytes)
	}
}

func TestDemoSecurityHeadersApplyToSuccessAndErrorResponses(t *testing.T) {
	handler := withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/error" {
			http.Error(w, "failure", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/ok", "/error"} {
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		for name, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"Referrer-Policy":        "no-referrer",
			"X-Frame-Options":        "SAMEORIGIN",
		} {
			if got := res.Header().Get(name); got != want {
				t.Errorf("%s %s = %q, want %q", path, name, got, want)
			}
		}
		if got := res.Header().Get("Content-Security-Policy"); !strings.Contains(got, "frame-ancestors 'self'") {
			t.Errorf("%s Content-Security-Policy = %q", path, got)
		}
	}
}
