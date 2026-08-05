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
		{http.MethodPost, "/api/admin/roles", `{"name":"x","tenant_id":"meridian"}`},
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
		// Viewers hold read (GET) access to their own tenant's admin state.
		{name: "viewer reads own tenant", path: "/api/admin/roles?tenant_id=acme", token: viewer, want: http.StatusOK},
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

func TestControlPlaneAuth_PolicyRolesAreLeastPrivilege(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	viewer := signControlPlaneToken(t, signer, "acme", "viewer")
	policyAdmin := signControlPlaneToken(t, signer, "acme", "policy_admin")
	tests := []struct {
		name, method, path, token string
		want                      int
	}{
		{name: "viewer reads policy", method: http.MethodGet, path: "/api/admin/policy?tenant_id=acme", token: viewer, want: http.StatusServiceUnavailable},
		{name: "viewer cannot mutate policy", method: http.MethodPost, path: "/api/admin/policy/preview?tenant_id=acme", token: viewer, want: http.StatusForbidden},
		{name: "policy admin mutates policy", method: http.MethodPost, path: "/api/admin/policy/preview?tenant_id=acme", token: policyAdmin, want: http.StatusServiceUnavailable},
		{name: "policy admin cannot manage roles", method: http.MethodGet, path: "/api/admin/roles?tenant_id=acme", token: policyAdmin, want: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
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

// The no-account "View demo" dashboard reads Meridian admin state anonymously.
// Only GETs qualify, only for the demo tenant, and never for the endpoints that
// expose enrollment secrets, invitations, or server internals.
func TestControlPlaneAuth_PublicMeridianReadOnlyDemo(t *testing.T) {
	srv, _ := newControlPlaneTestServer(t)

	public := []string{
		"/api/admin/roles?tenant_id=meridian",
		"/api/admin/managed-rules",
		"/api/admin/catalog",
		"/api/admin/device-config?tenant_id=meridian",
	}
	for _, path := range public {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		res := httptest.NewRecorder()
		srv.http.Handler.ServeHTTP(res, req)
		if res.Code == http.StatusUnauthorized || res.Code == http.StatusForbidden {
			t.Errorf("public demo read %s status = %d, want success", path, res.Code)
		}
	}

	protected := []struct {
		method, path, body string
	}{
		{http.MethodGet, "/api/admin/enrollment-credentials?tenant_id=meridian", ""},
		{http.MethodGet, "/api/admin/invitations?tenant_id=meridian", ""},
		{http.MethodGet, "/api/admin/operational-metrics", ""},
		{http.MethodGet, "/api/admin/roles?tenant_id=acme", ""},
		{http.MethodGet, "/api/admin/roles?tenant_id=meridian&tenant_id=acme", ""},
		{http.MethodPost, "/api/admin/roles?tenant_id=meridian", `{"name":"x"}`},
		{http.MethodPut, "/api/admin/device-config?tenant_id=meridian", `{"fail_open":false}`},
		{http.MethodDelete, "/api/admin/groups?tenant_id=meridian&id=g1", ""},
		{http.MethodPut, "/api/admin/groups/members?tenant_id=meridian&id=g1", `{"members":[]}`},
		{http.MethodPut, "/api/admin/groups/devices?tenant_id=meridian&id=g1", `{"device_ids":[]}`},
	}
	for _, tt := range protected {
		req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
		res := httptest.NewRecorder()
		srv.http.Handler.ServeHTTP(res, req)
		if res.Code != http.StatusUnauthorized {
			t.Errorf("protected %s %s status = %d, want %d", tt.method, tt.path, res.Code, http.StatusUnauthorized)
		}
	}
}

func TestControlPlaneAuth_PendingOnboardingTokensCannotReachAdminRoutes(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	pending, err := signer.SignForAuthSource("builder@example.com", unassignedTenant, []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, method, path, body string
	}{
		{name: "roles", method: http.MethodGet, path: "/api/admin/roles?tenant_id=meridian"},
		{name: "assistant", method: http.MethodPost, path: "/api/admin/ai-suggest?tenant_id=meridian", body: `{"message":"Draft a Rego policy","lang":"en"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+pending)
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusForbidden, res.Body.String())
			}
		})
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

func TestDemoCORSConfiguredAdminMutationContract(t *testing.T) {
	const allowedOrigin = "https://console.example"
	t.Setenv("AIFW_DEMO_CORS_ORIGINS", allowedOrigin)

	called := false
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.Header().Set("ETag", `"12"`)
		w.Header().Set("Idempotency-Replayed", "true")
		w.Header().Set("X-Correlation-ID", "de305d54-75b4-431b-adb2-eb6b9e546014")
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/api/admin/policy/rules", "/api/onboarding/join"} {
		called = false
		preflight := httptest.NewRequest(http.MethodOptions, "http://demo.test"+path, nil)
		preflight.Header.Set("Origin", allowedOrigin)
		preflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
		preflight.Header.Set("Access-Control-Request-Headers", "authorization, content-type, idempotency-key, x-correlation-id")
		preflightRes := httptest.NewRecorder()
		handler.ServeHTTP(preflightRes, preflight)
		if preflightRes.Code != http.StatusNoContent || called {
			t.Fatalf("%s preflight status=%d downstream_called=%v, want 204/false", path, preflightRes.Code, called)
		}
		if got := preflightRes.Header().Get("Access-Control-Allow-Origin"); got != allowedOrigin {
			t.Fatalf("%s preflight ACAO = %q, want %q", path, got, allowedOrigin)
		}
		for _, header := range []string{"Authorization", "Content-Type", "Idempotency-Key", "X-Correlation-ID"} {
			if !corsHeaderListContains(preflightRes.Header().Get("Access-Control-Allow-Headers"), header) {
				t.Fatalf("%s preflight does not allow %s: %v", path, header, preflightRes.Header())
			}
		}
		if !corsHeaderListContains(preflightRes.Header().Get("Access-Control-Allow-Methods"), http.MethodPost) {
			t.Fatalf("%s preflight does not allow POST: %v", path, preflightRes.Header())
		}
		if got := preflightRes.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Fatalf("%s preflight allows credentials: %q", path, got)
		}
	}

	actual := httptest.NewRequest(http.MethodPost, "http://demo.test/api/admin/policy/rules", strings.NewReader(`{}`))
	actual.Header.Set("Origin", allowedOrigin)
	actual.Header.Set("Authorization", "Bearer signed")
	actual.Header.Set("Content-Type", "application/json")
	actual.Header.Set("Idempotency-Key", "policy-request-0001")
	actualRes := httptest.NewRecorder()
	handler.ServeHTTP(actualRes, actual)
	if actualRes.Code != http.StatusOK || !called {
		t.Fatalf("actual status=%d downstream_called=%v, want 200/true", actualRes.Code, called)
	}
	if got := actualRes.Header().Get("Access-Control-Allow-Origin"); got != allowedOrigin || got == "*" {
		t.Fatalf("actual ACAO = %q, want exact configured origin", got)
	}
	for _, header := range []string{"ETag", "Idempotency-Replayed", "X-Correlation-ID"} {
		if !corsHeaderListContains(actualRes.Header().Get("Access-Control-Expose-Headers"), header) {
			t.Fatalf("actual response does not expose %s: %v", header, actualRes.Header())
		}
	}
	if actualRes.Header().Get("ETag") != `"12"` ||
		actualRes.Header().Get("Idempotency-Replayed") != "true" ||
		actualRes.Header().Get("X-Correlation-ID") == "" {
		t.Fatalf("downstream policy headers were not preserved: %v", actualRes.Header())
	}
	if got := actualRes.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("actual response allows credentials: %q", got)
	}

	called = false
	disallowed := httptest.NewRequest(http.MethodPost, "http://demo.test/api/admin/policy/rules", strings.NewReader(`{}`))
	disallowed.Header.Set("Origin", "https://evil.example")
	disallowed.Header.Set("Idempotency-Key", "policy-request-evil")
	disallowedRes := httptest.NewRecorder()
	handler.ServeHTTP(disallowedRes, disallowed)
	if disallowedRes.Code != http.StatusForbidden || called {
		t.Fatalf("disallowed status=%d downstream_called=%v, want 403/false", disallowedRes.Code, called)
	}
	if got := disallowedRes.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("disallowed ACAO = %q, want empty", got)
	}
}

func corsHeaderListContains(value, want string) bool {
	for _, field := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(field), want) {
			return true
		}
	}
	return false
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
