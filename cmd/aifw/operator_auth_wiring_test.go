package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// doReq issues a GET to path through mux with an optional Authorization header
// and returns the status code.
func doReq(mux *http.ServeMux, auth, path string) int {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code
}

// TestProtectedExtraRoutes_FailsClosedWithoutToken is the regression for the
// unauthenticated-dashboard/GDPR-erase gap: wire.go wraps the dashboard/GDPR/
// setup registrations in protectedExtraRoutes with the daemon's OperatorAuth
// config. When those routes exist but NO operator credential is configured, the
// call must return an error so the daemon fails closed (refuses to start) rather
// than exposing the routes unauthenticated.
func TestProtectedExtraRoutes_FailsClosedWithoutToken(t *testing.T) {
	clearOperatorAuthEnv(t) // no AIFW_OPERATOR_TOKEN / _SHA256

	register := func(mux *http.ServeMux) {
		mux.HandleFunc("/api/dashboard/gdpr/erase", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	}

	// Exactly the call wire.go makes, with an empty OperatorAuth config.
	got, err := protectedExtraRoutes(operatorAuthConfig{}, testOperatorAuthLogger(), register,
		"/api/dashboard/", "/api/setup/")
	if err == nil {
		t.Fatal("protectedExtraRoutes must fail closed when routes exist but no operator token is configured")
	}
	if got != nil {
		t.Fatal("no route handler should be returned on the fail-closed path")
	}
	if !strings.Contains(err.Error(), "operator_auth") {
		t.Fatalf("error = %q, want operator_auth guidance", err.Error())
	}
}

// TestProtectedExtraRoutes_EnforcesTokenWhenConfigured proves the wired guard
// actually rejects unauthenticated requests to a protected route and admits an
// authenticated one.
func TestProtectedExtraRoutes_EnforcesTokenWhenConfigured(t *testing.T) {
	clearOperatorAuthEnv(t)
	token := strings.Repeat("k", minOperatorTokenBytes)

	register := func(mux *http.ServeMux) {
		mux.HandleFunc("/api/dashboard/gdpr/erase", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	}
	extra, err := protectedExtraRoutes(
		operatorAuthConfig{BearerToken: token, Tenants: []string{"*"}, Roles: []string{"gdpr"}},
		testOperatorAuthLogger(), register, "/api/dashboard/", "/api/setup/")
	if err != nil {
		t.Fatalf("protectedExtraRoutes: %v", err)
	}
	mux := http.NewServeMux()
	extra(mux)

	// No token → rejected.
	if rec := doReq(mux, "", "/api/dashboard/gdpr/erase"); rec != http.StatusUnauthorized {
		t.Fatalf("unauthenticated erase status = %d, want 401", rec)
	}
	// Correct token → reaches the handler.
	if rec := doReq(mux, "Bearer "+token, "/api/dashboard/gdpr/erase"); rec != http.StatusNoContent {
		t.Fatalf("authenticated erase status = %d, want 204", rec)
	}
}
