package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newNativeAuthTestServer(t *testing.T) (*demoServer, *OrgTokenSigner) {
	t.Helper()
	// No env admin — exercise the native-account path in isolation.
	t.Setenv("DEMO_ADMIN_EMAIL", "")
	t.Setenv("DEMO_ADMIN_PASSWORD", "")
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	rt := &demoRuntime{
		orgSigner:   signer,
		orgRegistry: NewOrgRegistry(),
		accounts:    NewAccountStore(),
		roleMgr:     &roleManager{roles: defaultTenantRoles()},
	}
	srv, err := newDemoServer("127.0.0.1:0", rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.lis.Close() })
	return srv, signer
}

func postJSON(t *testing.T, call func(http.ResponseWriter, *http.Request), path, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	res := httptest.NewRecorder()
	call(res, req)
	var out map[string]any
	_ = json.Unmarshal(res.Body.Bytes(), &out)
	return res, out
}

func tokenAudience(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed token %q", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	aud, _ := claims["aud"].(string)
	return aud
}

// --- AccountStore ---

func TestAccountStore_CreateAndLookup(t *testing.T) {
	s := NewAccountStore()
	ctx := context.Background()
	if err := s.Create(ctx, "Alice@Example.com", []byte("hash")); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Duplicate (case-insensitive, since email is normalized) is rejected.
	if err := s.Create(ctx, "alice@example.com", []byte("hash2")); !errors.Is(err, ErrAccountExists) {
		t.Fatalf("duplicate create = %v, want ErrAccountExists", err)
	}
	acct, err := s.GetByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if acct.Email != "alice@example.com" || string(acct.PasswordHash) != "hash" {
		t.Fatalf("stored account = %+v", acct)
	}
	if _, err := s.GetByEmail(ctx, "nobody@example.com"); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("missing lookup = %v, want ErrAccountNotFound", err)
	}
}

// --- register handler ---

func TestAuthRegister_CreatesAccountAndAutoLogsIn(t *testing.T) {
	srv, signer := newNativeAuthTestServer(t)
	res, body := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"user@acme.io","password":"hunter2hunter"}`)
	if res.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 body=%s", res.Code, res.Body.String())
	}
	if body["needs_onboarding"] != true {
		t.Fatalf("needs_onboarding = %v, want true", body["needs_onboarding"])
	}
	if tid, _ := body["tenant_id"].(string); tid != "" {
		t.Fatalf("tenant_id = %q, want empty for a new account", tid)
	}
	token, _ := body["token"].(string)
	if token == "" {
		t.Fatal("no token issued")
	}
	if aud := tokenAudience(t, token); aud != "aifw://"+unassignedTenant {
		t.Fatalf("token aud = %q, want aifw://%s", aud, unassignedTenant)
	}
	// Verifiable by the signer.
	if _, err := signer.VerifyJWT(token); err != nil {
		t.Fatalf("issued token failed verification: %v", err)
	}
}

func TestAuthRegister_RejectsDuplicateAndBadPassword(t *testing.T) {
	srv, _ := newNativeAuthTestServer(t)
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"dup@acme.io","password":"hunter2hunter"}`); res.Code != http.StatusCreated {
		t.Fatalf("first register status = %d", res.Code)
	}
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"dup@acme.io","password":"hunter2hunter"}`); res.Code != http.StatusConflict {
		t.Fatalf("duplicate register status = %d, want 409", res.Code)
	}
	// Too short.
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"a@acme.io","password":"short"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("weak password status = %d, want 400", res.Code)
	}
	// Longer than bcrypt's 72-byte limit.
	long := strings.Repeat("a", 73)
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"b@acme.io","password":"`+long+`"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("overlong password status = %d, want 400", res.Code)
	}
}

// --- login handler (native) ---

func TestAuthLogin_NativeAccountAndFailOpen(t *testing.T) {
	srv, _ := newNativeAuthTestServer(t)
	// Fail-open: with no env admin but accounts available, an unknown login is
	// 401 (not the legacy 503 "not configured").
	if res, _ := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"ghost@acme.io","password":"whatever12"}`); res.Code != http.StatusUnauthorized {
		t.Fatalf("unknown login status = %d, want 401", res.Code)
	}
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"login@acme.io","password":"hunter2hunter"}`); res.Code != http.StatusCreated {
		t.Fatalf("register status = %d", res.Code)
	}
	if res, body := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"login@acme.io","password":"hunter2hunter"}`); res.Code != http.StatusOK || body["needs_onboarding"] != true {
		t.Fatalf("native login status = %d needs_onboarding=%v", res.Code, body["needs_onboarding"])
	}
	if res, _ := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"login@acme.io","password":"wrongpassword"}`); res.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", res.Code)
	}
}

// --- SECURITY: the _unassigned session token must not reach admin APIs ---

func TestUnassignedToken_RejectedByAdminAPI(t *testing.T) {
	srv, signer := newNativeAuthTestServer(t)
	token, err := signer.Sign("someone@acme.io", unassignedTenant, []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/admin/roles?tenant_id=" + unassignedTenant,
		"/api/admin/roles?tenant_id=meridian",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		srv.http.Handler.ServeHTTP(res, req)
		if res.Code != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403 body=%s", path, res.Code, res.Body.String())
		}
	}
}

// --- CORS: chrome-extension origins reach /api/client/* but not admin paths ---

func TestWithCORS_ExtensionOriginScopedToClientAPI(t *testing.T) {
	const extOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	nextCalled := false
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	// Allowed on the client + sensor APIs.
	for _, path := range []string{"/api/client/enroll", "/v1/sensor/events", "/v1/sensor/bundle"} {
		nextCalled = false
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		req.Header.Set("Origin", extOrigin)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if !nextCalled || res.Code != http.StatusOK {
			t.Fatalf("%s: nextCalled=%v code=%d, want true/200", path, nextCalled, res.Code)
		}
		if got := res.Header().Get("Access-Control-Allow-Origin"); got != extOrigin {
			t.Fatalf("%s ACAO = %q, want %q", path, got, extOrigin)
		}
	}
	// Preflight on the client API succeeds (204).
	pfReq := httptest.NewRequest(http.MethodOptions, "/api/client/enroll", nil)
	pfReq.Header.Set("Origin", extOrigin)
	pfRes := httptest.NewRecorder()
	handler.ServeHTTP(pfRes, pfReq)
	if pfRes.Code != http.StatusNoContent {
		t.Fatalf("preflight code = %d, want 204", pfRes.Code)
	}

	// Rejected on an admin path.
	nextCalled = false
	admReq := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id=acme", nil)
	admReq.Header.Set("Origin", extOrigin)
	admRes := httptest.NewRecorder()
	handler.ServeHTTP(admRes, admReq)
	if nextCalled || admRes.Code != http.StatusForbidden {
		t.Fatalf("admin path: nextCalled=%v code=%d, want false/403", nextCalled, admRes.Code)
	}
}

// --- config advertises native signup when accounts exist ---

func TestAuthConfig_NativeSignupFlag(t *testing.T) {
	srv, _ := newNativeAuthTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/auth/config", nil)
	res := httptest.NewRecorder()
	srv.handleAuthConfig(res, req)
	var cfg map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["nativeSignup"] != true {
		t.Fatalf("nativeSignup = %v, want true", cfg["nativeSignup"])
	}
}
