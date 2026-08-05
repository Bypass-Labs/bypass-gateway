package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
)

func TestDecodeRequestJSONRejectsUnknownAndTrailingValues(t *testing.T) {
	type payload struct {
		Mode string `json:"mode"`
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"mode":"block","typo":true}`},
		{name: "trailing object", body: `{"mode":"block"}{}`},
		{name: "trailing scalar", body: `{"mode":"block"} true`},
		{name: "empty", body: ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tc.body))
			var got payload
			if err := decodeRequestJSON(req, &got); err == nil {
				t.Fatal("decodeRequestJSON accepted an ambiguous payload")
			}
		})
	}

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"mode":"block"}`))
	var got payload
	if err := decodeRequestJSON(req, &got); err != nil || got.Mode != "block" {
		t.Fatalf("valid decode = %+v, err=%v", got, err)
	}
}

func TestAdminEnforcementModeRejectsUnknownJSONWithoutMutation(t *testing.T) {
	rm := &roleManager{roles: []policy.Role{{Name: "employee", Perms: policy.Permissions{Mode: tenant.ModeMonitor}}}}
	srv := &demoServer{rt: &demoRuntime{roleMgr: rm}}
	req := httptest.NewRequest(http.MethodPut, "/api/admin/enforcement-mode?tenant_id=meridian",
		strings.NewReader(`{"mode":"block","enforcment_mode":"block"}`))
	res := httptest.NewRecorder()

	srv.handleAdminEnforcementMode(res, req)

	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusBadRequest, res.Body.String())
	}
	if got := rm.roles[0].Perms.Mode; got != tenant.ModeMonitor {
		t.Fatalf("mode changed to %q after rejected request", got)
	}
}

func TestReadOnlyAPIRoutesEnforceMethod(t *testing.T) {
	srv := &demoServer{}
	for _, tc := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
	}{
		{name: "auth config", call: srv.handleAuthConfig},
		{name: "health", call: srv.handleHealthz},
		{name: "employees", call: srv.handleEmployees},
		{name: "scenarios", call: srv.handleScenarios},
		{name: "role", call: srv.handleRole},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := httptest.NewRecorder()
			tc.call(res, httptest.NewRequest(http.MethodPost, "/", nil))
			if res.Code != http.StatusMethodNotAllowed {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusMethodNotAllowed, res.Body.String())
			}
		})
	}
}

func TestRunRouteRejectsInvalidPromptEnvelopeBeforePipeline(t *testing.T) {
	srv := &demoServer{}
	for _, body := range []string{
		`{"employee_slug":"employee","prompt":""}`,
		`{"employee_slug":"employee","prompt":"hello","lang":"de"}`,
		`{"employee_slug":"employee","prompt":"hello","unexpected":true}`,
	} {
		res := httptest.NewRecorder()
		srv.handleRun(res, httptest.NewRequest(http.MethodPost, "/api/run", strings.NewReader(body)))
		if res.Code != http.StatusBadRequest {
			t.Fatalf("body %s status = %d, want %d response=%s", body, res.Code, http.StatusBadRequest, res.Body.String())
		}
	}
}

func TestDownloadRedirectBaseRejectsUnsafeConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "https", value: "https://downloads.example/releases/latest/", want: "https://downloads.example/releases/latest"},
		{name: "loopback development", value: "http://127.0.0.1:8080/files/latest", want: "http://127.0.0.1:8080/files/latest"},
		{name: "mutable prefix unspecified", value: "https://downloads.example/releases", wantErr: true},
		{name: "remote http", value: "http://downloads.example/releases", wantErr: true},
		{name: "credentials", value: "https://user:pass@downloads.example/releases", wantErr: true},
		{name: "query", value: "https://downloads.example/releases?token=secret", wantErr: true},
		{name: "active content scheme", value: "javascript:alert(1)", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("WCF_DOWNLOAD_BASE_URL", tc.value)
			got, err := wcfDownloadBase()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("wcfDownloadBase = %q, want error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("wcfDownloadBase = %q, err=%v, want %q", got, err, tc.want)
			}
		})
	}

	t.Setenv("WCF_DOWNLOAD_BASE_URL", "http://downloads.example/releases")
	srv := &demoServer{}
	for _, test := range []struct {
		name  string
		route string
		call  func(http.ResponseWriter, *http.Request)
	}{
		{name: "Windows MSI", route: "/downloads/wcf-client.msi", call: srv.handleMSIDownload},
		{name: "Linux raw amd64", route: "/downloads/wcf-client-linux-amd64", call: srv.handleLinuxAMD64Download},
		{name: "Linux raw arm64", route: "/downloads/wcf-client-linux-arm64", call: srv.handleLinuxARM64Download},
		{name: "Linux deb amd64", route: "/downloads/wcf-client-linux-amd64.deb", call: srv.handleLinuxAMD64DEBDownload},
		{name: "Linux deb arm64", route: "/downloads/wcf-client-linux-arm64.deb", call: srv.handleLinuxARM64DEBDownload},
		{name: "Linux rpm amd64", route: "/downloads/wcf-client-linux-amd64.rpm", call: srv.handleLinuxAMD64RPMDownload},
		{name: "Linux rpm arm64", route: "/downloads/wcf-client-linux-arm64.rpm", call: srv.handleLinuxARM64RPMDownload},
	} {
		t.Run(test.name, func(t *testing.T) {
			res := httptest.NewRecorder()
			test.call(res, httptest.NewRequest(http.MethodGet, test.route, nil))
			if res.Code != http.StatusServiceUnavailable || res.Header().Get("Location") != "" {
				t.Fatalf("unsafe redirect status=%d location=%q", res.Code, res.Header().Get("Location"))
			}
		})
	}
}

func TestAPICredentialsAndErrorsDefaultToNoStore(t *testing.T) {
	srv, _ := newControlPlaneTestServer(t)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id=acme", nil))
	if got := res.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("protected API Cache-Control = %q", got)
	}

	res = httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/api/auth/config", nil))
	if got := res.Header().Get("Cache-Control"); !strings.Contains(got, "max-age") {
		t.Fatalf("public auth config Cache-Control = %q", got)
	}
}

func TestRequestBearerRejectsDuplicateCredentials(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Add("Authorization", "Bearer first")
	req.Header.Add("Authorization", "Bearer second")
	if got := requestBearer(req); got != "" {
		t.Fatalf("requestBearer = %q, want rejection", got)
	}
}

func TestRemoteIPUsesValidatedForwardingFromTrustedCIDR(t *testing.T) {
	previous := trustedProxyPrefixes
	trustedProxyPrefixes = []string{"10.20.0.0/16", "::1"}
	t.Cleanup(func() { trustedProxyPrefixes = previous })

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.20.1.9:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 10.20.1.8")
	if got := remoteIPOf(req); got != "203.0.113.7" {
		t.Fatalf("trusted forwarded IP = %q", got)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.7")
	if got := remoteIPOf(req); got != "203.0.113.7" {
		t.Fatalf("spoofable forwarded chain resolved to %q", got)
	}

	req.RemoteAddr = "192.0.2.9:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.8")
	if got := remoteIPOf(req); got != "192.0.2.9" {
		t.Fatalf("untrusted forwarded IP = %q", got)
	}

	req.RemoteAddr = "[::1]:443"
	req.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := remoteIPOf(req); got != "::1" {
		t.Fatalf("invalid forwarded IP = %q", got)
	}
}

func TestClientAuthenticationDistinguishesFleetOutage(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://unused")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	rec := &OrgRecord{TenantID: "tenant-a", AppID: "app-a"}
	token, err := signer.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	srv := &demoServer{rt: &demoRuntime{orgSigner: signer, fleetStore: NewPGFleetStore(db)}}
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a&device_id=device-123", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if err := srv.authClientDevice(req, rec, "device-123"); !errors.Is(err, errClientAuthUnavailable) {
		t.Fatalf("auth error = %v, want errClientAuthUnavailable", err)
	}
}

func TestOrgRegistryLookupDistinguishesNotFoundFromOutage(t *testing.T) {
	registry := NewOrgRegistry()
	if _, err := registry.LookupByAppID(t.Context(), "missing-app"); !errors.Is(err, ErrOrgNotFound) {
		t.Fatalf("missing lookup err = %v, want ErrOrgNotFound", err)
	}

	db, err := sql.Open("pgx", "postgres://unused")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	registry = NewPGOrgRegistry(db)
	if _, err := registry.LookupByAppID(t.Context(), "app-a"); err == nil || errors.Is(err, ErrOrgNotFound) {
		t.Fatalf("outage lookup err = %v, want availability error", err)
	}

	srv := &demoServer{rt: &demoRuntime{orgRegistry: registry}}
	res := httptest.NewRecorder()
	srv.handleOrgAuthMethod(res, httptest.NewRequest(http.MethodGet, "/api/org/auth-method?app_id=app-a", nil))
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("handler status = %d, want %d body=%s", res.Code, http.StatusServiceUnavailable, res.Body.String())
	}
}

func TestCanceledCredentialPersistenceDoesNotMutateMemoryStores(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	registry := NewOrgRegistry()
	if err := registry.CreateContext(ctx, &OrgRecord{
		TenantID: "tenant-a", AppID: "app-a", AdminEmail: "admin@example.com",
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateContext err = %v, want context.Canceled", err)
	}
	if _, ok := registry.GetByTenant("tenant-a"); ok {
		t.Fatal("canceled organization create mutated registry")
	}

	refresh := NewRefreshStore()
	if _, err := refresh.StoreContext(ctx, "app-a", "user@example.com", "tenant-a", "device-123", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("StoreContext err = %v, want context.Canceled", err)
	}
	if len(refresh.entries) != 0 {
		t.Fatal("canceled refresh-token store mutated state")
	}
}

func TestCanceledRefreshMutationDoesNotConsumeOrRevokeToken(t *testing.T) {
	store := NewRefreshStore()
	token, err := store.Store("app-123", "user@example.com", "tenant-a", "device-123", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := store.Rotate(canceled, token, "app-123", "device-123"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Rotate error=%v, want context canceled", err)
	}
	if err := store.RevokeDevice(canceled, "tenant-a", "device-123"); !errors.Is(err, context.Canceled) {
		t.Fatalf("RevokeDevice error=%v, want context canceled", err)
	}
	if _, _, err := store.Rotate(context.Background(), token, "app-123", "device-123"); err != nil {
		t.Fatalf("canceled operations mutated token: %v", err)
	}
}

func TestClientRefreshReportsStoreOutage(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://unused")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	registry := NewOrgRegistry()
	rec := &OrgRecord{TenantID: "tenant-a", AppID: "app-123", AdminEmail: "admin@example.com", AdminAuthSource: authSourceBuiltin}
	if err := registry.Create(rec); err != nil {
		t.Fatal(err)
	}
	fleet := NewFleetStore()
	if err := fleet.RegisterDevice(&FleetDevice{TenantID: rec.TenantID, AppID: rec.AppID, DeviceID: "device-123"}); err != nil {
		t.Fatal(err)
	}
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv := &demoServer{rt: &demoRuntime{
		orgRegistry:  registry,
		fleetStore:   fleet,
		orgSigner:    signer,
		refreshStore: NewPGRefreshStore(db),
	}}
	req := httptest.NewRequest(http.MethodPost, "/api/client/refresh", strings.NewReader(
		`{"app_id":"app-123","refresh_token":"not-a-real-token","device_id":"device-123"}`))
	res := httptest.NewRecorder()
	srv.handleClientRefresh(res, req)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want=%d body=%s", res.Code, http.StatusServiceUnavailable, res.Body.String())
	}
}

func TestOrgProvisionRejectsUnknownEnforcementMode(t *testing.T) {
	srv := newOrgProvisionAuthTestServer(t)
	token, err := srv.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"tenant_slug":"Acme Bank","admin_email":"admin@example.com","sso_provider":"none","enforcement_mode":"permissive"}`
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()

	srv.handleOrgProvision(res, req)

	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusBadRequest, res.Body.String())
	}
	if _, ok := srv.rt.orgRegistry.GetByTenant("acme-bank"); ok {
		t.Fatal("invalid enforcement mode created an organization")
	}
}

func TestOrgProvisionRejectsInvalidEntraGroupMetadata(t *testing.T) {
	srv := newOrgProvisionAuthTestServer(t)
	token, err := srv.rt.orgSigner.Sign("admin@example.com", "tenant-a", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"tenant_slug":"Acme Bank","admin_email":"admin@example.com","sso_provider":"entra","entra_tenant_id":"11111111-1111-1111-1111-111111111111","enforcement_mode":"monitor","groups":[{"id":"same","name":"First","count":1},{"id":"same","name":"Second","count":2}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/org/provision", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()

	srv.handleOrgProvision(res, req)

	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusBadRequest, res.Body.String())
	}
	if _, ok := srv.rt.orgRegistry.GetByTenant("acme-bank"); ok {
		t.Fatal("invalid group metadata created an organization")
	}
}

func TestClientPoliciesFailClosedWithoutRoleManager(t *testing.T) {
	srv, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, srv, rec, "device-123")
	srv.rt.roleMgr = nil
	token, err := srv.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a&device_id=device-123", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()

	srv.handleClientPolicies(res, req)

	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusServiceUnavailable, res.Body.String())
	}
}

func TestClientPoliciesPreservesEmptyAssignmentAndRejectsStaleRole(t *testing.T) {
	for _, tc := range []struct {
		name         string
		configure    func(*testing.T, *demoServer, *OrgRecord)
		wantStatus   int
		wantPolicies int
	}{
		{
			name: "empty tenant roles",
			configure: func(_ *testing.T, srv *demoServer, rec *OrgRecord) {
				srv.rt.roleMgr.tenantRoles = map[string][]policy.Role{rec.TenantID: {}}
			},
			wantStatus: http.StatusOK,
		},
		{
			name: "stale device assignment",
			configure: func(t *testing.T, srv *demoServer, rec *OrgRecord) {
				updated, err := srv.rt.fleetStore.SetDeviceRoleContext(t.Context(), rec.TenantID, "device-123", "deleted-role")
				if err != nil || !updated {
					t.Fatalf("assign stale role updated=%v err=%v", updated, err)
				}
			},
			wantStatus: http.StatusConflict,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, rec := newClientUsageAuthTestServer(t)
			registerTokenTestDevice(t, srv, rec, "device-123")
			tc.configure(t, srv, rec)
			token, err := srv.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a&device_id=device-123", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			srv.handleClientPolicies(res, req)
			if res.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d body=%s", res.Code, tc.wantStatus, res.Body.String())
			}
			if res.Code == http.StatusOK {
				var payload struct {
					Policies     []adminRoleDTO `json:"policies"`
					AssignedRole string         `json:"assigned_role"`
				}
				if err := json.NewDecoder(res.Body).Decode(&payload); err != nil {
					t.Fatal(err)
				}
				if payload.AssignedRole != "" || len(payload.Policies) != tc.wantPolicies {
					t.Fatalf("empty assignment response = %+v", payload)
				}
			}
		})
	}
}

func TestAdminCannotDeleteFinalPolicyRole(t *testing.T) {
	rm := &roleManager{roles: []policy.Role{{Name: "only-role"}}}
	srv := &demoServer{rt: &demoRuntime{roleMgr: rm}}
	res := httptest.NewRecorder()
	srv.handleDeleteRole(res, httptest.NewRequest(http.MethodDelete, "/api/admin/roles/only-role", nil), "only-role")
	if res.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusConflict, res.Body.String())
	}
	if len(rm.roles) != 1 {
		t.Fatalf("roles = %d, want 1", len(rm.roles))
	}
}

func TestEnforcementModeReportsExactRoleState(t *testing.T) {
	for _, tc := range []struct {
		name      string
		roles     []policy.Role
		wantMode  string
		wantModes map[string]int
	}{
		{
			name: "mixed",
			roles: []policy.Role{
				{Name: "monitor", Perms: policy.Permissions{Mode: tenant.ModeMonitor}},
				{Name: "block", Perms: policy.Permissions{Mode: tenant.ModeBlock}},
			},
			wantMode:  "mixed",
			wantModes: map[string]int{"monitor": 1, "block": 1},
		},
		{name: "unconfigured", roles: []policy.Role{}, wantMode: "unconfigured", wantModes: map[string]int{}},
		{
			name:      "shadow",
			roles:     []policy.Role{{Name: "shadow", Perms: policy.Permissions{Mode: tenant.ModeShadow}}},
			wantMode:  "shadow",
			wantModes: map[string]int{"shadow": 1},
		},
		{
			name:      "unset",
			roles:     []policy.Role{{Name: "legacy", Perms: policy.Permissions{Mode: ""}}},
			wantMode:  "unset",
			wantModes: map[string]int{"unset": 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rm := &roleManager{roles: tc.roles}
			srv := &demoServer{rt: &demoRuntime{roleMgr: rm}}
			res := httptest.NewRecorder()
			srv.handleAdminEnforcementMode(res, httptest.NewRequest(http.MethodGet, "/api/admin/enforcement-mode", nil))
			if res.Code != http.StatusOK {
				t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
			}
			var body struct {
				Mode      string         `json:"mode"`
				RoleModes map[string]int `json:"role_modes"`
			}
			if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body.Mode != tc.wantMode || len(body.RoleModes) != len(tc.wantModes) {
				t.Fatalf("response = %+v, want mode=%q modes=%v", body, tc.wantMode, tc.wantModes)
			}
			for mode, count := range tc.wantModes {
				if body.RoleModes[mode] != count {
					t.Fatalf("response modes = %v, want %v", body.RoleModes, tc.wantModes)
				}
			}
		})
	}
}

func TestRuntimeUsesHotReloadedPolicyAndCatalogTogether(t *testing.T) {
	bootPolicy, livePolicy := &policy.Engine{}, &policy.Engine{}
	bootCatalog, liveCatalog := &catalog.Catalog{}, &catalog.Catalog{}
	srv := &demoServer{rt: &demoRuntime{
		pe: bootPolicy, cat: bootCatalog,
		roleMgr: &roleManager{pe: livePolicy, cat: liveCatalog},
	}}
	gotPolicy, gotCatalog := srv.policyCatalogSnapshot()
	if gotPolicy != livePolicy || gotCatalog != liveCatalog {
		t.Fatalf("snapshot policy=%p catalog=%p, want live policy=%p catalog=%p", gotPolicy, gotCatalog, livePolicy, liveCatalog)
	}
	if got := srv.catalogSnapshot(); got != liveCatalog {
		t.Fatalf("catalog snapshot = %p, want %p", got, liveCatalog)
	}
}

func TestToolArgumentParserRejectsMalformedOrTrailingJSON(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"id":"one"}{}`, `{bad`} {
		if _, err := parseToolArgs(raw); err == nil {
			t.Fatalf("parseToolArgs(%q) unexpectedly succeeded", raw)
		}
	}
	args, err := parseToolArgs(`{"id":"one","limit":2}`)
	if err != nil || args["id"] != "one" || args["limit"] != "2" {
		t.Fatalf("args = %#v, err=%v", args, err)
	}
	if _, err := (&toolExecutor{}).execute(context.Background(), "account.lookup", `{bad`); err == nil {
		t.Fatal("execute silently accepted malformed tool arguments")
	}
	placeholder, err := (&toolExecutor{}).execute(context.Background(), "account.lookup", `{}`)
	if err != nil || !isScriptedToolPlaceholder(placeholder) || !strings.Contains(placeholder, "was not executed") {
		t.Fatalf("fixture-only result = %q, err=%v", placeholder, err)
	}
}

func TestToolQueryDoesNotReportDatabaseFailureAsNotFound(t *testing.T) {
	db, err := sql.Open("pgx", "postgres://unused")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	te := &toolExecutor{db: &demoDB{db: db}}
	result, err := te.loanReview(t.Context(), map[string]string{"loan_id": "LOAN-1"})
	if err == nil {
		t.Fatalf("loanReview result = %q, want database error", result)
	}
}
