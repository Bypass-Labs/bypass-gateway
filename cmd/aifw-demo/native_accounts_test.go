package main

import (
	"context"
	"encoding/base64"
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
	"golang.org/x/crypto/bcrypt"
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
	tStore, err := tenant.NewMemoryStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &demoRuntime{
		orgSigner:    signer,
		orgRegistry:  NewOrgRegistry(),
		accounts:     NewAccountStore(),
		nativeSignup: true,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		roleMgr:      &roleManager{roles: defaultTenantRoles()},
		tStore:       tStore,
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

func TestAuthRegister_CreatesPendingOnboardingSession(t *testing.T) {
	srv, signer := newNativeAuthTestServer(t)
	res, body := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"user@acme.io","password":"hunter2hunter","organization_name":"Acme Bank"}`)
	if res.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 body=%s", res.Code, res.Body.String())
	}
	if body["needs_onboarding"] != true {
		t.Fatalf("needs_onboarding = %v, want true", body["needs_onboarding"])
	}
	if tid, _ := body["tenant_id"].(string); tid != "" {
		t.Fatalf("tenant_id = %q, want empty pending tenant", tid)
	}
	if _, ok := body["app_id"]; ok {
		t.Fatalf("signup unexpectedly returned app_id: %#v", body["app_id"])
	}
	if _, ok := body["tenant_url"]; ok {
		t.Fatalf("signup unexpectedly returned tenant_url: %#v", body["tenant_url"])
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
	if _, err := srv.rt.accounts.GetByEmail(t.Context(), "user@acme.io"); err != nil {
		t.Fatalf("account lookup err = %v", err)
	}
	if len(srv.rt.orgRegistry.byTenant) != 0 {
		t.Fatalf("signup provisioned %d tenants, want 0", len(srv.rt.orgRegistry.byTenant))
	}
	if _, err := srv.rt.tStore.Get(t.Context(), "acme-bank"); !errors.Is(err, tenant.ErrTenantNotFound) {
		t.Fatalf("runtime tenant lookup err = %v, want ErrTenantNotFound", err)
	}
}

func TestAuthRegister_RejectsDuplicateAndBadPassword(t *testing.T) {
	srv, _ := newNativeAuthTestServer(t)
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"dup@acme.io","password":"hunter2hunter","organization_name":"Dup Co"}`); res.Code != http.StatusCreated {
		t.Fatalf("first register status = %d", res.Code)
	}
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"dup@acme.io","password":"hunter2hunter","organization_name":"Dup Co"}`); res.Code != http.StatusOK {
		t.Fatalf("duplicate retry status = %d, want 200", res.Code)
	}
	// Too short.
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"a@acme.io","password":"short","organization_name":"Short Co"}`); res.Code != http.StatusBadRequest {
		t.Fatalf("weak password status = %d, want 400", res.Code)
	}
	// Longer than bcrypt's 72-byte limit.
	long := strings.Repeat("a", 73)
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"b@acme.io","password":"`+long+`","organization_name":"Long Co"}`); res.Code != http.StatusBadRequest {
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
		`{"email":"login@acme.io","password":"hunter2hunter","organization_name":"Login Co"}`); res.Code != http.StatusCreated {
		t.Fatalf("register status = %d", res.Code)
	}
	beforeTenants := len(srv.rt.orgRegistry.byTenant)
	if res, body := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"login@acme.io","password":"hunter2hunter"}`); res.Code != http.StatusOK || body["needs_onboarding"] != true || body["tenant_id"] != "" {
		t.Fatalf("native login status = %d needs_onboarding=%v", res.Code, body["needs_onboarding"])
	}
	if res, body := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"login@acme.io","password":"hunter2hunter","purpose":"client_exchange"}`); res.Code != http.StatusOK || body["needs_onboarding"] != true || body["exchange_token"] != "" {
		t.Fatalf("pending exchange status = %d onboarding=%v token=%v, want 200/true/empty", res.Code, body["needs_onboarding"], body["exchange_token"])
	}
	if res, _ := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"login@acme.io","password":"wrongpassword"}`); res.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", res.Code)
	}
	if afterTenants := len(srv.rt.orgRegistry.byTenant); afterTenants != beforeTenants {
		t.Fatalf("login allocated extra tenant: before=%d after=%d", beforeTenants, afterTenants)
	}
}

func TestNativeSignupCompletesOnboardingIntoTenantAdminSession(t *testing.T) {
	srv, signer := newNativeAuthTestServer(t)
	regRes, regBody := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"owner@acme.io","password":"hunter2hunter","organization_name":"Acme Bank"}`)
	if regRes.Code != http.StatusCreated || regBody["needs_onboarding"] != true {
		t.Fatalf("register status=%d body=%s", regRes.Code, regRes.Body.String())
	}
	pendingToken, _ := regBody["token"].(string)
	if pendingToken == "" {
		t.Fatal("register returned no pending token")
	}

	req := httptest.NewRequest(http.MethodPost, "/api/org/provision",
		strings.NewReader(orgProvisionBodyForEmailAndSlug("owner@acme.io", "Acme Bank")))
	req.Header.Set("Authorization", "Bearer "+pendingToken)
	res := httptest.NewRecorder()
	srv.handleOrgProvision(res, req)
	var provisioned map[string]any
	if err := json.Unmarshal(res.Body.Bytes(), &provisioned); err != nil {
		t.Fatal(err)
	}
	if res.Code != http.StatusOK || provisioned["tenant_id"] != "acme-bank" {
		t.Fatalf("provision status=%d body=%s", res.Code, res.Body.String())
	}
	adminToken, _ := provisioned["token"].(string)
	if adminToken == "" {
		t.Fatal("provision returned no admin token")
	}
	if aud := tokenAudience(t, adminToken); aud != "aifw://acme-bank" {
		t.Fatalf("admin token aud = %q, want aifw://acme-bank", aud)
	}
	claims, err := signer.VerifyJWT(adminToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims["auth_source"] != authSourceNative {
		t.Fatalf("auth_source = %v, want native", claims["auth_source"])
	}

	replayReq := httptest.NewRequest(http.MethodPost, "/api/org/provision",
		strings.NewReader(orgProvisionBodyForEmailAndSlug("owner@acme.io", "Acme Bank")))
	replayReq.Header.Set("Authorization", "Bearer "+pendingToken)
	replayRes := httptest.NewRecorder()
	srv.handleOrgProvision(replayRes, replayReq)
	var replay map[string]any
	if err := json.Unmarshal(replayRes.Body.Bytes(), &replay); err != nil {
		t.Fatal(err)
	}
	if replayRes.Code != http.StatusOK || replay["tenant_id"] != "acme-bank" || len(srv.rt.orgRegistry.byTenant) != 1 {
		t.Fatalf("replay status=%d body=%s tenants=%d", replayRes.Code, replayRes.Body.String(), len(srv.rt.orgRegistry.byTenant))
	}

	loginRes, loginBody := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"owner@acme.io","password":"hunter2hunter","purpose":"client_exchange"}`)
	if loginRes.Code != http.StatusOK || loginBody["needs_onboarding"] != false || loginBody["tenant_id"] != "acme-bank" {
		t.Fatalf("login status=%d body=%s", loginRes.Code, loginRes.Body.String())
	}
	if exchange, _ := loginBody["exchange_token"].(string); exchange == "" {
		t.Fatalf("exchange token missing from login body=%s", loginRes.Body.String())
	}
}

func TestNativeSignupDisabledByDefaultWithoutDisablingExistingLogin(t *testing.T) {
	// An account store alone must not expose self-registration.
	disabled := &demoServer{rt: &demoRuntime{accounts: NewAccountStore()}}
	configReq := httptest.NewRequest(http.MethodGet, "/api/auth/config", nil)
	configRes := httptest.NewRecorder()
	disabled.handleAuthConfig(configRes, configReq)
	var config map[string]any
	if err := json.Unmarshal(configRes.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if config["nativeSignup"] != false {
		t.Fatalf("nativeSignup = %v, want false", config["nativeSignup"])
	}
	if res, _ := postJSON(t, disabled.handleAuthRegister, "/api/auth/register",
		`{"email":"blocked@acme.io","password":"hunter2hunter"}`); res.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled register status = %d, want 503 body=%s", res.Code, res.Body.String())
	}

	// Disabling new signup must not strand accounts created while the explicit
	// opt-in was enabled.
	srv, _ := newNativeAuthTestServer(t)
	if res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"existing@acme.io","password":"hunter2hunter","organization_name":"Existing Co"}`); res.Code != http.StatusCreated {
		t.Fatalf("setup register status = %d body=%s", res.Code, res.Body.String())
	}
	srv.rt.nativeSignup = false
	if res, body := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"existing@acme.io","password":"hunter2hunter"}`); res.Code != http.StatusOK || body["email"] != "existing@acme.io" {
		t.Fatalf("existing login status = %d body=%s", res.Code, res.Body.String())
	}
}

func TestNativeLoginDoesNotInheritFirebaseOrganizationByEmail(t *testing.T) {
	srv, signer := newNativeAuthTestServer(t)
	const email = "victim@example.com"

	// Reproduce the vulnerable ordering: the unverified native credential is
	// registered first, then the legitimate external identity provisions an
	// organization with the same email address.
	hash, err := bcrypt.GenerateFromPassword([]byte("hunter2hunter"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	if err := srv.rt.accounts.Create(t.Context(), email, hash); err != nil {
		t.Fatalf("create native account: %v", err)
	}
	if err := srv.rt.orgRegistry.Create(&OrgRecord{
		TenantID: "victim-org", AppID: "app-victim", AdminEmail: email,
		AdminAuthSource: authSourceFirebase, SSOProvider: "none", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	res, body := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"`+email+`","password":"hunter2hunter","purpose":"client_exchange"}`)
	if res.Code != http.StatusOK || body["needs_onboarding"] != true {
		t.Fatalf("login status=%d needs_onboarding=%v body=%s", res.Code, body["needs_onboarding"], res.Body.String())
	}
	if body["tenant_id"] != "" || body["exchange_token"] != "" {
		t.Fatalf("provider-confused login received organization credentials: %#v", body)
	}
	token, _ := body["token"].(string)
	if tokenAudience(t, token) != "aifw://"+unassignedTenant {
		t.Fatalf("native collision token audience = %q", tokenAudience(t, token))
	}
	claims, err := signer.VerifyJWT(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims["auth_source"] != authSourceNative {
		t.Fatalf("auth_source = %v, want native", claims["auth_source"])
	}

	lookupReq := httptest.NewRequest(http.MethodGet, "/api/org/lookup?email="+email, nil)
	lookupReq.Header.Set("Authorization", "Bearer "+token)
	lookupRes := httptest.NewRecorder()
	srv.handleOrgLookup(lookupRes, lookupReq)
	var lookup map[string]any
	_ = json.Unmarshal(lookupRes.Body.Bytes(), &lookup)
	if lookupRes.Code != http.StatusOK || lookup["found"] != false {
		t.Fatalf("cross-provider lookup status=%d body=%s", lookupRes.Code, lookupRes.Body.String())
	}

	adminReq := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id=victim-org", nil)
	adminReq.Header.Set("Authorization", "Bearer "+token)
	adminRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(adminRes, adminReq)
	if adminRes.Code != http.StatusForbidden {
		t.Fatalf("cross-provider admin status=%d, want 403 body=%s", adminRes.Code, adminRes.Body.String())
	}
}

func TestNativeSignupRetryReusesExistingPendingAccountWithoutDuplicate(t *testing.T) {
	srv, signer := newNativeAuthTestServer(t)
	const email = "native-owner@example.com"
	firstRes, firstBody := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"`+email+`","password":"hunter2hunter","organization_name":"Native Org"}`)
	if firstRes.Code != http.StatusCreated {
		t.Fatalf("register status = %d body=%s", firstRes.Code, firstRes.Body.String())
	}
	if firstBody["needs_onboarding"] != true {
		t.Fatalf("first signup body=%#v", firstBody)
	}

	secondRes, secondBody := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"`+email+`","password":"hunter2hunter","organization_name":"Native Org"}`)
	if secondRes.Code != http.StatusOK {
		t.Fatalf("retry status = %d body=%s", secondRes.Code, secondRes.Body.String())
	}
	if secondBody["needs_onboarding"] != true || secondBody["tenant_id"] != "" {
		t.Fatalf("retry body = %#v, want recovered pending session", secondBody)
	}
	if len(srv.rt.orgRegistry.byTenant) != 0 {
		t.Fatalf("tenant count = %d, want 0 before onboarding", len(srv.rt.orgRegistry.byTenant))
	}

	res, body := postJSON(t, srv.handleAuthLogin, "/api/auth/login",
		`{"email":"`+email+`","password":"hunter2hunter"}`)
	if res.Code != http.StatusOK || body["needs_onboarding"] != true || body["tenant_id"] != "" {
		t.Fatalf("login did not retain pending signup: status=%d body=%s", res.Code, res.Body.String())
	}
	for _, field := range []string{"token"} {
		raw, _ := body[field].(string)
		claims, err := signer.VerifyJWT(raw)
		if err != nil {
			t.Fatalf("%s verification: %v", field, err)
		}
		if claims["auth_source"] != authSourceNative {
			t.Fatalf("%s auth_source=%v, want native", field, claims["auth_source"])
		}
		if aud := tokenAudience(t, raw); aud != "aifw://"+unassignedTenant {
			t.Fatalf("%s aud=%q, want aifw://%s", field, aud, unassignedTenant)
		}
	}
}

func TestAuthRegister_DoesNotLeaveOrphanAccountWhenSignupHookFails(t *testing.T) {
	srv, _ := newNativeAuthTestServer(t)
	srv.rt.nativeSignupAfterAccountCreate = func(context.Context) error {
		return errors.New("forced signup failure")
	}

	res, _ := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"rollback@acme.io","password":"hunter2hunter","organization_name":"Rollback Org"}`)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 body=%s", res.Code, res.Body.String())
	}
	if _, err := srv.rt.accounts.GetByEmail(t.Context(), "rollback@acme.io"); !errors.Is(err, ErrAccountNotFound) {
		t.Fatalf("account lookup err = %v, want ErrAccountNotFound", err)
	}
	if len(srv.rt.orgRegistry.byTenant) != 0 {
		t.Fatalf("tenant count = %d, want 0", len(srv.rt.orgRegistry.byTenant))
	}

	srv.rt.nativeSignupAfterAccountCreate = nil
	retryRes, retryBody := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
		`{"email":"rollback@acme.io","password":"hunter2hunter","organization_name":"Rollback Org"}`)
	if retryRes.Code != http.StatusCreated {
		t.Fatalf("retry status = %d, want 201 body=%s", retryRes.Code, retryRes.Body.String())
	}
	if retryBody["needs_onboarding"] != true || retryBody["tenant_id"] != "" {
		t.Fatalf("retry body = %#v, want recovered pending session", retryBody)
	}
}

func TestNativeSignupOnboardingAllocatesDistinctTenantIDsForSameOrganizationName(t *testing.T) {
	srv, _ := newNativeAuthTestServer(t)
	tests := []struct {
		email string
		token string
	}{
		{email: "first@example.com"},
		{email: "second@example.com"},
	}

	tenantIDs := make(map[string]string, len(tests))
	for i, tc := range tests {
		res, body := postJSON(t, srv.handleAuthRegister, "/api/auth/register",
			`{"email":"`+tc.email+`","password":"hunter2hunter","organization_name":"Acme Bank"}`)
		if res.Code != http.StatusCreated || body["needs_onboarding"] != true {
			t.Fatalf("%s signup status = %d body=%s", tc.email, res.Code, res.Body.String())
		}
		token, _ := body["token"].(string)
		if token == "" {
			t.Fatalf("%s token missing from body=%#v", tc.email, body)
		}
		tests[i].token = token
	}

	for _, tc := range tests {
		req := httptest.NewRequest(http.MethodPost, "/api/org/provision",
			strings.NewReader(orgProvisionBodyForEmailAndSlug(tc.email, "Acme Bank")))
		req.Header.Set("Authorization", "Bearer "+tc.token)
		res := httptest.NewRecorder()
		srv.handleOrgProvision(res, req)
		var body map[string]any
		if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if res.Code != http.StatusOK {
			t.Fatalf("%s provision status = %d body=%s", tc.email, res.Code, res.Body.String())
		}
		tenantID, _ := body["tenant_id"].(string)
		if tenantID == "" {
			t.Fatalf("%s tenant_id missing from body=%#v", tc.email, body)
		}
		tenantIDs[tc.email] = tenantID
	}

	if tenantIDs["first@example.com"] == tenantIDs["second@example.com"] {
		t.Fatalf("same tenant allocated twice: %+v", tenantIDs)
	}
	if len(srv.rt.orgRegistry.byTenant) != 2 {
		t.Fatalf("tenant count = %d, want 2", len(srv.rt.orgRegistry.byTenant))
	}
}

func TestOnboardingRejectsLegacyAndDeviceGatewayTokens(t *testing.T) {
	srv, signer := newNativeAuthTestServer(t)
	legacy, err := signer.sign("admin@example.com", "tenant-a", []string{"admin"}, tokenUseAccess, "", "", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	device, err := signer.SignDevice("admin@example.com", "tenant-a", []string{"admin"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{"legacy": legacy, "device": device} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/org/lookup?email=admin@example.com", nil)
			req.Header.Set("Authorization", "Bearer "+raw)
			if _, err := srv.authOnboardingUser(req); err == nil {
				t.Fatal("token was accepted for browser onboarding")
			}
		})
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

	// Allowed on the client + sensor APIs and on the public key set required to
	// verify signed policy bundles.
	allowed := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/client/enroll"},
		{http.MethodPost, "/v1/sensor/events"},
		{http.MethodGet, "/v1/sensor/bundle"},
		{http.MethodGet, "/api/org/jwks"},
	}
	for _, call := range allowed {
		nextCalled = false
		req := httptest.NewRequest(call.method, call.path, nil)
		req.Header.Set("Origin", extOrigin)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if !nextCalled || res.Code != http.StatusOK {
			t.Fatalf("%s: nextCalled=%v code=%d, want true/200", call.path, nextCalled, res.Code)
		}
		if got := res.Header().Get("Access-Control-Allow-Origin"); got != extOrigin {
			t.Fatalf("%s ACAO = %q, want %q", call.path, got, extOrigin)
		}
		if call.path == "/api/client/enroll" && !corsHeaderListContains(res.Header().Get("Access-Control-Expose-Headers"), "X-Correlation-ID") {
			t.Fatalf("enrollment response does not expose its correlation header: %v", res.Header())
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
	if !strings.Contains(pfRes.Header().Get("Access-Control-Allow-Headers"), "X-Correlation-ID") {
		t.Fatalf("preflight does not permit X-Correlation-ID: %v", pfRes.Header())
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

	// The public-key exception is exact; adjacent organization routes stay closed.
	nextCalled = false
	nearReq := httptest.NewRequest(http.MethodGet, "/api/org/jwks/private", nil)
	nearReq.Header.Set("Origin", extOrigin)
	nearRes := httptest.NewRecorder()
	handler.ServeHTTP(nearRes, nearReq)
	if nextCalled || nearRes.Code != http.StatusForbidden {
		t.Fatalf("adjacent JWKS path: nextCalled=%v code=%d, want false/403", nextCalled, nearRes.Code)
	}
}

func TestCORS_ExtensionCanFetchGatewayJWKS(t *testing.T) {
	const extOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	srv, _ := newNativeAuthTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/org/jwks", nil)
	req.Header.Set("Origin", extOrigin)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%s", res.Code, res.Body.String())
	}
	if got := res.Header().Get("Access-Control-Allow-Origin"); got != extOrigin {
		t.Fatalf("ACAO = %q, want %q", got, extOrigin)
	}
	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) == 0 {
		t.Fatalf("invalid JWKS body %q: %v", res.Body.String(), err)
	}
}

// --- config advertises native signup only when explicitly enabled ---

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

func TestStrictDemoOptIn(t *testing.T) {
	for _, tt := range []struct {
		value   string
		want    bool
		wantErr bool
	}{
		{value: "", want: false},
		{value: "0", want: false},
		{value: "1", want: true},
		{value: "true", wantErr: true},
		{value: " 1", wantErr: true},
		{value: "yes", wantErr: true},
	} {
		t.Run(tt.value, func(t *testing.T) {
			t.Setenv(demoAllowUnverifiedNativeSignupEnv, tt.value)
			got, err := strictDemoOptIn(demoAllowUnverifiedNativeSignupEnv)
			if (err != nil) != tt.wantErr {
				t.Fatalf("strictDemoOptIn() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("strictDemoOptIn() = %v, want %v", got, tt.want)
			}
		})
	}
}
