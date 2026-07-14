package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminEnrollmentCredentialsRequiresBoundTenantAdministrator(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	admin := signControlPlaneToken(t, signer, "acme", "admin")
	viewer := signControlPlaneToken(t, signer, "acme", "viewer")
	policyAdmin := signControlPlaneToken(t, signer, "acme", "policy_admin")
	unregisteredAdmin := signControlPlaneToken(t, signer, "globex", "admin")
	attacker, err := signer.Sign("attacker@example.com", "acme", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	providerConfused, err := signer.SignForAuthSource("admin@example.com", "acme", []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		method string
		path   string
		token  string
		want   int
	}{
		{name: "anonymous", method: http.MethodGet, path: "/api/admin/enrollment-credentials?tenant_id=acme", want: http.StatusUnauthorized},
		{name: "viewer", method: http.MethodGet, path: "/api/admin/enrollment-credentials?tenant_id=acme", token: viewer, want: http.StatusForbidden},
		{name: "policy admin", method: http.MethodGet, path: "/api/admin/enrollment-credentials?tenant_id=acme", token: policyAdmin, want: http.StatusForbidden},
		{name: "wrong tenant", method: http.MethodGet, path: "/api/admin/enrollment-credentials?tenant_id=globex", token: admin, want: http.StatusForbidden},
		{name: "unregistered admin", method: http.MethodGet, path: "/api/admin/enrollment-credentials?tenant_id=globex", token: unregisteredAdmin, want: http.StatusForbidden},
		{name: "unbound admin email", method: http.MethodGet, path: "/api/admin/enrollment-credentials?tenant_id=acme", token: attacker, want: http.StatusForbidden},
		{name: "unbound identity provider", method: http.MethodGet, path: "/api/admin/enrollment-credentials?tenant_id=acme", token: providerConfused, want: http.StatusForbidden},
		{name: "missing tenant", method: http.MethodGet, path: "/api/admin/enrollment-credentials", token: admin, want: http.StatusBadRequest},
		{name: "method", method: http.MethodPost, path: "/api/admin/enrollment-credentials?tenant_id=acme", token: admin, want: http.StatusMethodNotAllowed},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, test.path, nil)
			if test.token != "" {
				req.Header.Set("Authorization", "Bearer "+test.token)
			}
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != test.want {
				t.Fatalf("status = %d, want %d body=%s", res.Code, test.want, res.Body.String())
			}
			if got := res.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
			if test.want == http.StatusMethodNotAllowed && res.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("Allow = %q, want GET", res.Header().Get("Allow"))
			}
			if test.want != http.StatusOK && json.Valid(res.Body.Bytes()) && test.name != "method" {
				var body map[string]any
				if err := json.Unmarshal(res.Body.Bytes(), &body); err == nil {
					if _, disclosed := body["app_id"]; disclosed {
						t.Fatal("denied response disclosed app_id")
					}
				}
			}
		})
	}
}

func TestAdminEnrollmentCredentialsFailsClosedWithoutRegistry(t *testing.T) {
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := newDemoServer("127.0.0.1:0", &demoRuntime{
		orgSigner: signer,
		roleMgr:   &roleManager{roles: defaultTenantRoles()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.lis.Close() })
	token, err := signer.Sign("admin@example.com", "meridian", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/admin/enrollment-credentials?tenant_id=meridian", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusServiceUnavailable, res.Body.String())
	}
	if res.Body.String() == "" || !json.Valid(res.Body.Bytes()) {
		t.Fatalf("expected bounded JSON error, got %q", res.Body.String())
	}
	if got := res.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestAdminEnrollmentCredentialsReturnsOwnOrganizationSecret(t *testing.T) {
	srv, signer := newControlPlaneTestServer(t)
	admin := signControlPlaneToken(t, signer, "acme", "admin")
	req := httptest.NewRequest(http.MethodGet,
		"https://gateway.webcook.app/api/admin/enrollment-credentials?tenant_id=acme", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	if got := res.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var body map[string]string
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"tenant_id": "acme", "tenant_url": "https://gateway.webcook.app", "app_id": "wcf_acme", "auth_method": "none",
	}
	if len(body) != len(want) {
		t.Fatalf("response fields = %#v, want only %#v", body, want)
	}
	for key, value := range want {
		if body[key] != value {
			t.Fatalf("%s = %q, want %q", key, body[key], value)
		}
	}
}

func TestAdminEnrollmentCredentialsAcceptsFirebaseBoundAdministrator(t *testing.T) {
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	registry := NewOrgRegistry()
	if err := registry.Create(&OrgRecord{
		TenantID: "acme", AppID: "wcf_firebase", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceFirebase, SSOProvider: "google",
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := newDemoServer("127.0.0.1:0", &demoRuntime{
		orgSigner: signer, orgRegistry: registry, roleMgr: &roleManager{roles: defaultTenantRoles()},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.lis.Close() })
	token, err := signer.SignForAuthSource("admin@example.com", "acme", []string{"admin"}, authSourceFirebase)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet,
		"https://gateway.webcook.app/api/admin/enrollment-credentials?tenant_id=acme", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["app_id"] != "wcf_firebase" || body["auth_method"] != "google" {
		t.Fatalf("response = %#v, want the Firebase-bound legacy organization credential", body)
	}
}
