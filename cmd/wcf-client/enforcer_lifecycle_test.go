package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func assertEnforcerStopped(t *testing.T, enforcer *PolicyEnforcer) {
	t.Helper()
	select {
	case <-enforcer.stopCh:
	default:
		t.Fatal("previous policy enforcer was not stopped")
	}
}

func assertEnforcerRunning(t *testing.T, enforcer *PolicyEnforcer) {
	t.Helper()
	select {
	case <-enforcer.stopCh:
		t.Fatal("policy enforcer was stopped")
	default:
	}
}

func forceConfigTempWriteFailure(t *testing.T, cfg *Config) ConfigSnapshot {
	t.Helper()
	if err := cfg.Save(); err != nil {
		t.Fatalf("persist initial config: %v", err)
	}
	if err := os.Mkdir(cfg.path+".tmp", 0o700); err != nil {
		t.Fatalf("block config temp file: %v", err)
	}
	data, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatalf("read initial config: %v", err)
	}
	var persisted ConfigSnapshot
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode initial config: %v", err)
	}
	return persisted
}

func readPersistedConfig(t *testing.T, path string) ConfigSnapshot {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persisted config: %v", err)
	}
	var persisted ConfigSnapshot
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("decode persisted config: %v", err)
	}
	return persisted
}

func TestProxyReplaceEnforcerStopsPreviousTenant(t *testing.T) {
	cfg := &Config{}
	proxy := NewProxy(cfg, nil)
	oldEnforcer := NewPolicyEnforcer(cfg)
	newEnforcer := NewPolicyEnforcer(cfg)
	proxy.SetEnforcer(oldEnforcer)

	proxy.ReplaceEnforcer(newEnforcer)

	if got := proxy.Enforcer(); got != newEnforcer {
		t.Fatalf("active enforcer = %p, want %p", got, newEnforcer)
	}
	assertEnforcerStopped(t, oldEnforcer)
	proxy.ClearEnforcer()
	assertEnforcerStopped(t, newEnforcer)
}

func TestDashboardLogoutClearsOrganizationStateAndEnforcer(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://old.example", TenantID: "old-tenant", AppID: "old-app",
		AuthToken: "old-token", RefreshToken: "old-refresh", Email: "old@example.com",
		path: filepath.Join(t.TempDir(), "config.json"),
	}
	proxy := NewProxy(cfg, nil)
	oldEnforcer := NewPolicyEnforcer(cfg)
	proxy.SetEnforcer(oldEnforcer)
	routingHarness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	dashboard := &Dashboard{cfg: cfg, proxy: proxy, routingHooks: routingHarness.hooks()}

	req := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	rec := httptest.NewRecorder()
	dashboard.handleLogout(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("logout status = %d body=%s", rec.Code, rec.Body.String())
	}
	if proxy.Enforcer() != nil {
		t.Fatal("logout retained the organization enforcer")
	}
	assertEnforcerStopped(t, oldEnforcer)
	snap := cfg.Snapshot()
	if snap.Mode != "" || snap.TenantURL != "" || snap.TenantID != "" || snap.AppID != "" || snap.AuthToken != "" || snap.RefreshToken != "" || snap.Email != "" {
		t.Fatalf("logout retained organization session state: %+v", snap)
	}
	if !reflect.DeepEqual(routingHarness.calls, []string{"clear-proxy", "remove-trust"}) {
		t.Fatalf("logout crossed identity boundary before cleanup: %v", routingHarness.calls)
	}
}

func TestDashboardLogoutSaveFailureRestoresStateAndEnforcer(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://old.example", TenantID: "old-tenant", AppID: "old-app",
		AuthToken: "old-token", RefreshToken: "old-refresh", Email: "old@example.com",
		path: filepath.Join(t.TempDir(), "config.json"),
	}
	persistedBefore := forceConfigTempWriteFailure(t, cfg)
	memoryBefore := cfg.Snapshot()
	proxy := NewProxy(cfg, nil)
	oldEnforcer := NewPolicyEnforcer(cfg)
	proxy.SetEnforcer(oldEnforcer)
	routingHarness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	dashboard := &Dashboard{cfg: cfg, proxy: proxy, routingHooks: routingHarness.hooks()}

	rec := httptest.NewRecorder()
	dashboard.handleLogout(rec, httptest.NewRequest(http.MethodPost, "/api/logout", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("logout status = %d, want %d body=%s", rec.Code, http.StatusInternalServerError, rec.Body.String())
	}
	if got := cfg.Snapshot(); got != memoryBefore {
		t.Fatalf("failed logout changed in-memory config: got %+v want %+v", got, memoryBefore)
	}
	if got := readPersistedConfig(t, cfg.path); got != persistedBefore {
		t.Fatalf("failed logout changed persisted config: got %+v want %+v", got, persistedBefore)
	}
	if got := proxy.Enforcer(); got != oldEnforcer {
		t.Fatalf("failed logout changed active enforcer: got %p want %p", got, oldEnforcer)
	}
	assertEnforcerRunning(t, oldEnforcer)
}

func TestDashboardModeSwitchClearsPriorOrganizationIdentity(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://old.example", AppID: "old-app",
		AuthToken: "old-token", RefreshToken: "old-refresh", Email: "old@example.com",
		path: filepath.Join(t.TempDir(), "config.json"),
	}
	proxy := NewProxy(cfg, nil)
	oldEnforcer := NewPolicyEnforcer(cfg)
	proxy.SetEnforcer(oldEnforcer)
	routingHarness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	dashboard := &Dashboard{cfg: cfg, proxy: proxy, routingHooks: routingHarness.hooks()}

	req := httptest.NewRequest(http.MethodPost, "/api/mode", strings.NewReader(`{"mode":"selfserve"}`))
	rec := httptest.NewRecorder()
	dashboard.handleMode(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("mode status = %d body=%s", rec.Code, rec.Body.String())
	}
	assertEnforcerStopped(t, oldEnforcer)
	snap := cfg.Snapshot()
	if snap.Mode != "selfserve" || snap.TenantURL != "" || snap.AppID != "" || snap.AuthToken != "" || snap.RefreshToken != "" || snap.Email != "" {
		t.Fatalf("mode switch retained organization identity: %+v", snap)
	}
	if !reflect.DeepEqual(routingHarness.calls, []string{"clear-proxy", "remove-trust"}) {
		t.Fatalf("mode switch crossed identity boundary before cleanup: %v", routingHarness.calls)
	}
}

func TestDashboardModeSwitchSaveFailureRestoresStateAndEnforcer(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://old.example", AppID: "old-app",
		AuthToken: "old-token", RefreshToken: "old-refresh", Email: "old@example.com",
		path: filepath.Join(t.TempDir(), "config.json"),
	}
	persistedBefore := forceConfigTempWriteFailure(t, cfg)
	memoryBefore := cfg.Snapshot()
	proxy := NewProxy(cfg, nil)
	oldEnforcer := NewPolicyEnforcer(cfg)
	proxy.SetEnforcer(oldEnforcer)
	routingHarness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	dashboard := &Dashboard{cfg: cfg, proxy: proxy, routingHooks: routingHarness.hooks()}

	req := httptest.NewRequest(http.MethodPost, "/api/mode", strings.NewReader(`{"mode":"selfserve"}`))
	rec := httptest.NewRecorder()
	dashboard.handleMode(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("mode status = %d, want %d body=%s", rec.Code, http.StatusInternalServerError, rec.Body.String())
	}
	if got := cfg.Snapshot(); got != memoryBefore {
		t.Fatalf("failed mode switch changed in-memory config: got %+v want %+v", got, memoryBefore)
	}
	if got := readPersistedConfig(t, cfg.path); got != persistedBefore {
		t.Fatalf("failed mode switch changed persisted config: got %+v want %+v", got, persistedBefore)
	}
	if got := proxy.Enforcer(); got != oldEnforcer {
		t.Fatalf("failed mode switch changed active enforcer: got %p want %p", got, oldEnforcer)
	}
	assertEnforcerRunning(t, oldEnforcer)
}

func TestDashboardReenrollmentReplacesPriorTenantEnforcer(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/client/enroll":
			_ = json.NewEncoder(w).Encode(enrollResponse{
				OK: true, ProjectID: "new-tenant", AuthToken: "new-token", RefreshToken: "new-refresh", Email: "new@example.com",
				SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
			})
		case "/api/client/policies":
			if got := r.Header.Get("Authorization"); got != "Bearer new-token" {
				t.Errorf("policy authorization = %q", got)
			}
			_, _ = w.Write([]byte(`{"policies":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gateway.Close()

	cfg := &Config{
		Mode: "org", TenantURL: "https://old.example", TenantID: "old-tenant", AppID: "old-app", DeviceID: "device-123",
		AuthToken: "old-token", RefreshToken: "old-refresh", Email: "old@example.com",
		path: filepath.Join(t.TempDir(), "config.json"),
	}
	proxy := NewProxy(cfg, nil)
	oldEnforcer := NewPolicyEnforcer(cfg)
	oldEnforcer.mu.Lock()
	oldEnforcer.roles = []ClientRole{{Name: "old-tenant-policy", Mode: "block", ModelsAllow: []string{"old-model"}}}
	oldEnforcer.synced = true
	oldEnforcer.mu.Unlock()
	proxy.SetEnforcer(oldEnforcer)
	routingHarness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	routingHooks := routingHarness.hooks()
	clearRouting := routingHooks.clearProxy
	routingHooks.clearProxy = func(proxyAddr, dashboardAddr, caCertPath string) error {
		if snap := cfg.Snapshot(); snap.TenantID != "old-tenant" || snap.AuthToken != "old-token" {
			t.Fatalf("new tenant was published before routing cleanup: %+v", snap)
		}
		return clearRouting(proxyAddr, dashboardAddr, caCertPath)
	}
	removeTrust := routingHooks.removeTrust
	routingHooks.removeTrust = func(caCertPath string) error {
		if snap := cfg.Snapshot(); snap.TenantID != "old-tenant" || snap.AuthToken != "old-token" {
			t.Fatalf("new tenant was published before trust cleanup: %+v", snap)
		}
		return removeTrust(caCertPath)
	}
	dashboard := &Dashboard{
		cfg: cfg, proxy: proxy, routingHooks: routingHooks,
		serviceInstall: make(chan struct{}), autoInstallServiceOnEnrollment: true,
	}

	body := fmt.Sprintf(`{"tenant_url":%q,"app_id":"new-app"}`, gateway.URL)
	req := httptest.NewRequest(http.MethodPost, "/api/enroll", strings.NewReader(body))
	rec := httptest.NewRecorder()
	dashboard.handleEnroll(rec, req)
	defer proxy.ClearEnforcer()

	if rec.Code != http.StatusOK {
		t.Fatalf("enrollment status = %d body=%s", rec.Code, rec.Body.String())
	}
	select {
	case <-dashboard.ServiceInstallCh():
	default:
		t.Fatal("successful interactive enrollment did not request the background-service handoff")
	}
	if !strings.Contains(rec.Body.String(), `"background_service_installing":true`) {
		t.Fatalf("enrollment response did not report automatic startup handoff: %s", rec.Body.String())
	}
	assertEnforcerStopped(t, oldEnforcer)
	if proxy.Enforcer() == nil || proxy.Enforcer() == oldEnforcer {
		t.Fatal("re-enrollment did not publish a new policy enforcer")
	}
	snap := cfg.Snapshot()
	if snap.TenantURL != gateway.URL || snap.TenantID != "new-tenant" || snap.AppID != "new-app" || snap.AuthToken != "new-token" || snap.Email != "new@example.com" {
		t.Fatalf("new enrollment was not committed coherently: %+v", snap)
	}
	if policies := proxy.Enforcer().Policies(); len(policies) != 0 {
		t.Fatalf("new tenant inherited old policies: %+v", policies)
	}
	if !reflect.DeepEqual(routingHarness.calls, []string{"clear-proxy", "remove-trust"}) {
		t.Fatalf("re-enrollment crossed tenants before routing cleanup: %v", routingHarness.calls)
	}
}

func TestDashboardEnrollmentSaveFailureRestoresPriorTenantFailClosed(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/client/enroll":
			_ = json.NewEncoder(w).Encode(enrollResponse{
				OK: true, ProjectID: "new-tenant", AuthToken: "new-token", RefreshToken: "new-refresh", Email: "new@example.com",
				SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
			})
		case "/api/client/policies":
			http.Error(w, "policy service unavailable", http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gateway.Close()

	configTarget := filepath.Join(t.TempDir(), "config.json")
	if err := os.Mkdir(configTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Mode: "org", TenantURL: gateway.URL, TenantID: "old-tenant", AppID: "old-app", DeviceID: "device-123",
		AuthToken: "old-token", RefreshToken: "old-refresh", Email: "old@example.com",
		path: configTarget,
	}
	proxy := NewProxy(cfg, nil)
	oldEnforcer := NewPolicyEnforcer(cfg)
	oldEnforcer.mu.Lock()
	oldEnforcer.roles = []ClientRole{{Name: "old-policy", Mode: "block", ModelsAllow: []string{"old-model"}}}
	oldEnforcer.synced = true
	oldEnforcer.mu.Unlock()
	proxy.SetEnforcer(oldEnforcer)
	t.Cleanup(proxy.ClearEnforcer)
	routingHarness := &dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}
	dashboard := &Dashboard{cfg: cfg, proxy: proxy, routingHooks: routingHarness.hooks()}

	body := fmt.Sprintf(`{"tenant_url":%q,"app_id":"new-app"}`, gateway.URL)
	recorder := httptest.NewRecorder()
	dashboard.handleEnroll(recorder, httptest.NewRequest(http.MethodPost, "/api/enroll", strings.NewReader(body)))

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("enrollment status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	assertEnforcerStopped(t, oldEnforcer)
	snap := cfg.Snapshot()
	if snap.TenantURL != gateway.URL || snap.TenantID != "old-tenant" || snap.AppID != "old-app" || snap.AuthToken != "old-token" || snap.RefreshToken != "old-refresh" || snap.Email != "old@example.com" {
		t.Fatalf("failed enrollment did not restore prior configuration: %+v", snap)
	}
	recovery := proxy.Enforcer()
	if recovery == nil {
		t.Fatal("failed enrollment left the organization proxy without an enforcer")
	}
	if verdict := recovery.EvaluateProvider("api.openai.com", "OpenAI", "gpt-4", "/v1/chat/completions"); verdict == nil || !verdict.Blocked || verdict.Type != "policy_unavailable" {
		t.Fatalf("recovery enforcer did not fail closed: %+v", verdict)
	}
}

func TestValidClientMode(t *testing.T) {
	for _, mode := range []string{"selfserve", "org", "guest"} {
		if !validClientMode(mode) {
			t.Errorf("valid mode %q rejected", mode)
		}
	}
	for _, mode := range []string{"", "admin", "monitor", "ORG"} {
		if validClientMode(mode) {
			t.Errorf("invalid mode %q accepted", mode)
		}
	}
}

func TestApplyClientModeClearsPriorOrganizationIdentity(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://old.example", AppID: "old-app",
		AuthToken: "old-token", RefreshToken: "old-refresh", Email: "old@example.com",
	}
	if err := applyClientMode(cfg, "guest"); err != nil {
		t.Fatal(err)
	}
	snap := cfg.Snapshot()
	if snap.Mode != "guest" || snap.TenantURL != "" || snap.AppID != "" || snap.AuthToken != "" || snap.RefreshToken != "" || snap.Email != "" {
		t.Fatalf("CLI mode switch retained organization identity: %+v", snap)
	}
	if err := applyClientMode(cfg, "admin"); err == nil {
		t.Fatal("invalid CLI mode was accepted")
	}
}

func TestWindowsServiceInstallMessageExplainsPerUserBoundary(t *testing.T) {
	err := windowsServiceInstallError()
	for _, want := range []string{"unavailable", "per-user", "signed-in user's session"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Windows service install error %q does not contain %q", err, want)
		}
	}
}

func TestPersistServiceConfigIncludesCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client-config.json")
	cfg := &Config{
		Mode: "org", TenantURL: "https://tenant.example", AppID: "app-id",
		AuthToken: "secret-token", RefreshToken: "secret-refresh", Email: "user@example.com",
		ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401", path: path,
	}
	if err := persistServiceConfig(cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted ConfigSnapshot
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.AuthToken != "secret-token" || persisted.RefreshToken != "secret-refresh" ||
		persisted.TenantURL != "https://tenant.example" || persisted.AppID != "app-id" {
		t.Fatalf("service configuration was incomplete: %+v", persisted)
	}
}

func TestPersistServiceConfigFailureStopsInstallPreparation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client-config.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{AuthToken: "must-not-be-lost", path: path}
	if err := persistServiceConfig(cfg); err == nil || !strings.Contains(err.Error(), "persist service configuration") {
		t.Fatalf("persistence failure = %v", err)
	}
}

func TestUserServiceInstallersPersistBeforeStarting(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	dir := filepath.Dir(testFile)
	for _, tc := range []struct {
		file       string
		startToken string
	}{
		{file: "service_linux.go", startToken: `deps.systemctl("enable", systemdUnit)`},
		{file: "service_darwin.go", startToken: `deps.launchctl(context.Background(), "bootstrap", domainTarget, plistPath)`},
	} {
		data, err := os.ReadFile(filepath.Join(dir, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		source := string(data)
		persistAt := strings.Index(source, "persistServiceConfig(cfg)")
		startAt := strings.Index(source, tc.startToken)
		if persistAt < 0 || startAt < 0 || persistAt > startAt {
			t.Errorf("%s does not persist configuration before service start", tc.file)
		}
	}
}

func TestMainCompletesInitialPolicySyncBeforeStartupRouting(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	syncCall := strings.Index(text, "startupEnforcer.Start()")
	routingCall := strings.Index(text, "if shouldAutoActivateRouting(cfg.Snapshot())")
	if syncCall < 0 || routingCall < 0 || syncCall >= routingCall {
		t.Fatal("initial policy sync must complete before startup routing can claim the native routing lock")
	}
	if strings.Contains(text, `goSafe("initial_policy_sync", startupEnforcer.Start)`) {
		t.Fatal("initial policy sync still races startup routing in a goroutine")
	}
}

func TestCleanupClientInstallationRetainsOwnershipStateUntilOSCleanupSucceeds(t *testing.T) {
	var calls []string
	attempt := 0
	removeCredentials := func() error {
		calls = append(calls, "credentials")
		return nil
	}
	err := cleanupClientInstallation(
		"127.0.0.1:8400",
		func(addr string) error {
			calls = append(calls, "proxy:"+addr)
			if attempt == 0 {
				return errors.New("proxy failure")
			}
			return nil
		},
		func() error {
			calls = append(calls, "tls")
			if attempt == 0 {
				return errors.New("TLS failure")
			}
			return nil
		},
		removeCredentials,
	)
	if got, want := strings.Join(calls, ","), "proxy:127.0.0.1:8400"; got != want {
		t.Fatalf("cleanup calls = %q, want %q", got, want)
	}
	if err == nil {
		t.Fatal("cleanup failures were not returned")
	}
	if !strings.Contains(err.Error(), "proxy failure") {
		t.Errorf("cleanup error %q does not contain the proxy failure", err)
	}
	if strings.Contains(err.Error(), "TLS failure") {
		t.Errorf("TLS cleanup ran despite the proxy failure: %q", err)
	}

	attempt++
	calls = nil
	if err := cleanupClientInstallation(
		"127.0.0.1:8400",
		func(addr string) error {
			calls = append(calls, "proxy:"+addr)
			return nil
		},
		func() error {
			calls = append(calls, "tls")
			return nil
		},
		removeCredentials,
	); err != nil {
		t.Fatalf("cleanup retry failed: %v", err)
	}
	if got, want := strings.Join(calls, ","), "proxy:127.0.0.1:8400,tls,credentials"; got != want {
		t.Fatalf("retry calls = %q, want %q", got, want)
	}
}

func TestCleanupClientInstallationReportsCredentialRemovalFailure(t *testing.T) {
	err := cleanupClientInstallation(
		"127.0.0.1:8400",
		func(string) error { return nil },
		func() error { return nil },
		func() error { return errors.New("credential failure") },
	)
	if err == nil || !strings.Contains(err.Error(), "credential failure") {
		t.Fatalf("credential removal failure was not returned: %v", err)
	}
}

func TestRemoveClientCredentialConfigDeletesPersistedTokens(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath(), []byte(`{"auth_token":"secret","refresh_token":"refresh"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath()+".tmp", []byte(`{"auth_token":"stale-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(configDir(), "policy-v2-lkg.json")
	if err := os.WriteFile(cachePath, []byte(`{"bundle":"policy"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	temporaryCache := filepath.Join(configDir(), ".policy-v2-lkg-stale")
	if err := os.WriteFile(temporaryCache, []byte(`{"bundle":"temporary"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	historyPath := filepath.Join(configDir(), "recent-requests.json")
	if err := os.WriteFile(historyPath, []byte(`{"requests":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	temporaryHistory := filepath.Join(configDir(), ".recent-requests-stale")
	if err := os.WriteFile(temporaryHistory, []byte(`{"requests":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removeClientCredentialConfig(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configPath(), configPath() + ".tmp", cachePath, temporaryCache, historyPath, temporaryHistory} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("credential configuration %s still exists after cleanup: %v", path, err)
		}
	}
	if err := removeClientCredentialConfig(); err != nil {
		t.Fatalf("repeated credential cleanup should be idempotent: %v", err)
	}
}

func TestDashboardStatusRequiresSuccessfulPolicySync(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://tenant.example", AppID: "app-id",
		AuthToken: "token", RefreshToken: "refresh", DeviceID: "device-123",
	}
	proxy := NewProxy(cfg, nil)
	enforcer := NewPolicyEnforcer(cfg)
	enforcer.recordSyncFailure(errors.New("gateway unavailable"))
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)
	dashboard := &Dashboard{cfg: cfg, proxy: proxy}

	readStatus := func() statusResponse {
		recorder := httptest.NewRecorder()
		dashboard.handleStatus(recorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
		}
		var status statusResponse
		if err := json.NewDecoder(recorder.Body).Decode(&status); err != nil {
			t.Fatal(err)
		}
		return status
	}

	status := readStatus()
	if status.GatewayConnected || !status.EnforcementOn || status.PolicySyncReady || status.EnforcementReady {
		t.Fatalf("failed sync was reported active: %+v", status)
	}
	if !strings.Contains(status.PolicySyncError, "gateway unavailable") {
		t.Fatalf("policy sync error = %q", status.PolicySyncError)
	}

	enforcer.mu.Lock()
	enforcer.synced = true
	enforcer.syncError = ""
	enforcer.lastSyncedAt = time.Now()
	enforcer.mu.Unlock()
	status = readStatus()
	if !status.GatewayConnected || !status.EnforcementOn || !status.PolicySyncReady || status.EnforcementReady || status.PolicySyncedAt == "" {
		t.Fatalf("policy sync was not separated from end-to-end protection readiness: %+v", status)
	}

	enforcer.recordSyncFailure(errors.New("refresh delayed"))
	status = readStatus()
	if !status.GatewayConnected || !status.PolicySyncReady || status.EnforcementReady || !strings.Contains(status.PolicySyncError, "refresh delayed") {
		t.Fatalf("refresh failure did not preserve the last validated policy state: %+v", status)
	}
	if !strings.Contains(string(dashboardHTML), "Policy sync required before inspected AI traffic can proceed") {
		t.Fatal("dashboard does not explain the fail-closed policy synchronization state")
	}
	if !strings.Contains(string(dashboardHTML), "Organization protection active (policy refresh delayed)") {
		t.Fatal("dashboard has no copy for a delayed policy refresh")
	}
	if !strings.Contains(string(dashboardHTML), "Policy ready; CA trust required") ||
		!strings.Contains(string(dashboardHTML), "Policy ready; routing setup required") {
		t.Fatal("dashboard does not explain incomplete protection readiness")
	}
	if !strings.Contains(string(dashboardHTML), "System proxy is active, but CA trust is still required") {
		t.Fatal("dashboard still conflates routing with CA trust")
	}
}

func TestDashboardStatusExposesAssignedRoleWithoutActiveQuota(t *testing.T) {
	cfg := &Config{path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	enforcer := NewPolicyEnforcer(cfg)
	enforcer.roles = []ClientRole{{Name: "observer", Mode: "monitor"}}
	enforcer.assignedRole = "observer"
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)

	recorder := httptest.NewRecorder()
	dashboard := &Dashboard{cfg: cfg, proxy: proxy}
	dashboard.handleStatus(recorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	var status statusResponse
	if err := json.NewDecoder(recorder.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.RoleQuota == nil || status.RoleQuota.Role != "observer" ||
		status.RoleQuota.RequestsPerMinute != 0 || status.RoleQuota.TokensPerDay != 0 || !status.RoleQuota.AccountingReady {
		t.Fatalf("unlimited assigned role was not exposed: %+v", status.RoleQuota)
	}
	if enforcer.EffectiveRoleQuota().active() {
		t.Fatal("an assigned role with zero budgets must remain unenforced")
	}
}

func TestDashboardStatusAndGuideExposePerProcessCATrust(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	dashboard := &Dashboard{cfg: cfg, proxy: NewProxy(cfg, ca)}
	recorder := httptest.NewRecorder()
	dashboard.handleStatus(recorder, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	var status statusResponse
	if err := json.NewDecoder(recorder.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.CACertPath != ca.CertPath() || status.Platform != runtime.GOOS {
		t.Fatalf("manual setup status is incomplete: %+v", status)
	}

	html := string(dashboardHTML)
	for _, required := range []string{
		"System routing is the default.",
		"these variables do not change system-wide trust",
		"NODE_EXTRA_CA_CERTS",
		"python3 -m certifi",
		"SSL_CERT_FILE",
		"REQUESTS_CA_BUNDLE",
		"--cacert",
		"Use the Setup Guide for per-process proxy and CA trust",
	} {
		if !strings.Contains(html, required) {
			t.Errorf("manual setup guide is missing %q", required)
		}
	}
}

func TestProtectionReadyRequiresEveryLayer(t *testing.T) {
	if !protectionReady(true, true, true, true) {
		t.Fatal("complete protection state was not ready")
	}
	for name, values := range map[string][4]bool{
		"policy":  {false, true, true, true},
		"TLS":     {true, false, true, true},
		"trust":   {true, true, false, true},
		"routing": {true, true, true, false},
	} {
		if protectionReady(values[0], values[1], values[2], values[3]) {
			t.Errorf("protection reported ready without %s", name)
		}
	}
}

func TestRemoveLocalTLSArtifactsDeletesPrivateMaterial(t *testing.T) {
	if isCATrusted(localCACertPath()) {
		t.Skip("test must not alter a real trusted CA")
	}
	t.Setenv("HOME", t.TempDir())
	caDir := filepath.Join(configDir(), "ca")
	if err := os.MkdirAll(caDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "wfca.key"), []byte("test-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := removeLocalTLSArtifacts(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(caDir); !os.IsNotExist(err) {
		t.Fatalf("CA directory still exists after cleanup: %v", err)
	}
	if err := removeLocalTLSArtifacts(); err != nil {
		t.Fatalf("repeated TLS cleanup should be idempotent: %v", err)
	}
}

func TestAutomaticProxyEnableFailsClearlyWhenUnsupported(t *testing.T) {
	if systemProxySupported() {
		t.Skip("current platform supports automatic proxy configuration")
	}
	cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	dashboard := &Dashboard{cfg: cfg, proxy: NewProxy(cfg, nil)}
	req := httptest.NewRequest(http.MethodPost, "/api/proxy-env", strings.NewReader(`{"enable":true}`))
	rec := httptest.NewRecorder()

	dashboard.handleProxyEnv(rec, req)

	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("unsupported automatic proxy status = %d, want %d body=%s", rec.Code, http.StatusNotImplemented, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "not supported") {
		t.Fatalf("unsupported automatic proxy response is not actionable: %s", rec.Body.String())
	}
}

func TestAutomaticProxyEnableRequiresVerifiedOrganizationPolicy(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://gateway.example.test", AppID: "wcf_test",
		ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401",
	}
	proxy := NewProxy(cfg, nil)
	enforcer := NewPolicyEnforcer(cfg)
	enforcer.recordSyncFailure(errors.New("policy bundle endpoint returned HTTP 503"))
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)
	dashboard := &Dashboard{cfg: cfg, proxy: proxy}
	req := httptest.NewRequest(http.MethodPost, "/api/proxy-env", strings.NewReader(`{"enable":true}`))
	rec := httptest.NewRecorder()

	dashboard.handleProxyEnv(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusConflict, rec.Body.String())
	}
	var response struct {
		Error           string `json:"error"`
		Code            string `json:"code"`
		PolicySyncError string `json:"policy_sync_error"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.Code != "policy_sync_required" || response.Error == "" ||
		response.PolicySyncError != "policy bundle endpoint returned HTTP 503" {
		t.Fatalf("unexpected policy readiness response: %+v", response)
	}
}

func TestRoutingPolicySyncGatePreservesDisableAndLastKnownGoodRecovery(t *testing.T) {
	cfg := &Config{Mode: "org", TenantURL: "https://gateway.example.test", AppID: "wcf_test"}
	proxy := NewProxy(cfg, nil)
	enforcer := NewPolicyEnforcer(cfg)
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)
	snap := cfg.Snapshot()

	if _, required := routingPolicySyncRequired(true, snap, nil); !required {
		t.Fatal("routing enable was allowed without an organization policy enforcer")
	}
	if _, required := routingPolicySyncRequired(false, snap, proxy); required {
		t.Fatal("routing disable was blocked by initial policy synchronization")
	}
	if _, required := routingPolicySyncRequired(true, snap, proxy); !required {
		t.Fatal("routing enable was allowed without a verified policy")
	}

	enforcer.mu.Lock()
	enforcer.synced = true
	enforcer.syncError = "refresh delayed"
	enforcer.mu.Unlock()
	status, required := routingPolicySyncRequired(true, snap, proxy)
	if required || !status.Ready || status.SyncError != "refresh delayed" {
		t.Fatalf("last-known-good policy did not preserve routing recovery: required=%v status=%+v", required, status)
	}
}

func TestOrganizationRoutingStaysOffWhenTLSInitializationFailed(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://gateway.example.test", AppID: "wcf_test",
		ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401",
	}
	proxy := NewProxy(cfg, nil)
	proxy.SetTLSInitializationError(errors.New("CA certificate and private key do not match"))
	enforcer := NewPolicyEnforcer(cfg)
	enforcer.mu.Lock()
	enforcer.synced = true
	enforcer.mu.Unlock()
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)
	dashboard := &Dashboard{cfg: cfg, proxy: proxy}
	statusReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	statusRec := httptest.NewRecorder()
	dashboard.handleStatus(statusRec, statusReq)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", statusRec.Code, http.StatusOK, statusRec.Body.String())
	}
	var status statusResponse
	if err := json.NewDecoder(statusRec.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	if status.TLSInspect || status.TLSInspectError != "CA certificate and private key do not match" {
		t.Fatalf("status did not expose the TLS startup failure: %+v", status)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/proxy-env", strings.NewReader(`{"enable":true}`))
	rec := httptest.NewRecorder()

	dashboard.handleProxyEnv(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusConflict, rec.Body.String())
	}
	var response map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response["code"] != "tls_inspection_unavailable" ||
		response["tls_inspection_error"] != "CA certificate and private key do not match" ||
		!strings.Contains(response["error"], "direct access") {
		t.Fatalf("unexpected TLS fail-safe response: %+v", response)
	}
	for _, message := range []string{
		"TLS repair required",
		"TLS inspection failed and organization AI requests are blocked",
	} {
		if !strings.Contains(string(dashboardHTML), message) {
			t.Fatalf("dashboard does not explain TLS startup recovery state: missing %q", message)
		}
	}
}

func TestUnenrolledOrganizationRoutingStaysOffWhenTLSInitializationFailed(t *testing.T) {
	cfg := &Config{Mode: "org", ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	proxy := NewProxy(cfg, nil)
	proxy.SetTLSInitializationError(errors.New("CA material unavailable"))
	dashboard := &Dashboard{cfg: cfg, proxy: proxy}
	req := httptest.NewRequest(http.MethodPost, "/api/proxy-env", strings.NewReader(`{"enable":true}`))
	rec := httptest.NewRecorder()

	dashboard.handleProxyEnv(rec, req)

	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "tls_inspection_unavailable") {
		t.Fatalf("unenrolled organization routing was not blocked: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDashboardSerializesRoutingAndTrustMutations(t *testing.T) {
	source, err := os.ReadFile("dashboard.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	if !strings.Contains(text, "routingMu") || !strings.Contains(text, "sync.Mutex") {
		t.Fatal("dashboard has no shared routing/trust mutation lock")
	}
	for _, handler := range []string{"handleProxyEnv", "handleTLSInspect"} {
		start := strings.Index(text, "func (d *Dashboard) "+handler)
		if start < 0 {
			t.Fatalf("missing %s", handler)
		}
		next := strings.Index(text[start+1:], "\nfunc ")
		section := text[start:]
		if next >= 0 {
			section = text[start : start+1+next]
		}
		if !strings.Contains(section, "d.beginRoutingOperation(") ||
			!strings.Contains(section, "defer d.finishRoutingOperation()") {
			t.Fatalf("%s does not serialize routing/trust mutation", handler)
		}
	}
}

func TestDashboardPolicySyncDiagnosticsAreSafeAndKeepDisableAvailable(t *testing.T) {
	html := string(dashboardHTML)
	for _, required := range []string{
		"function organizationPolicySyncPending(s)",
		"typeof s.policy_sync_error === 'string'",
		"routingStatus.textContent = policySyncRequiredMessage(s)",
		"document.getElementById('tlsDesc').textContent = policySyncRequiredMessage(s)",
		"if (!disabling && !cleaning && organizationPolicySyncPending(currentState))",
		"var syncBlocked = e.code === 'policy_sync_required'",
		"var routingActive = !!s.system_proxy_set || !!s.routing_partial",
		"Routing partially active",
		"Use Disable below to remove client-owned routing",
	} {
		if !strings.Contains(html, required) {
			t.Errorf("dashboard policy readiness contract is missing %q", required)
		}
	}
	if strings.Contains(html, "innerHTML = policySyncRequiredMessage") {
		t.Fatal("policy synchronization diagnostics are rendered as HTML")
	}
	tlsStart := strings.Index(html, "// TLS inspection status")
	if tlsStart < 0 {
		t.Fatal("dashboard TLS status section is missing")
	}
	tlsSection := html[tlsStart:]
	active := strings.Index(tlsSection, "if (routingMayBeActive) {")
	pending := strings.Index(tlsSection, "} else if (policySyncPending) {")
	if active < 0 || pending < 0 || active > pending {
		t.Fatal("active routing recovery is not evaluated before the policy synchronization wait state")
	}
	activeSection := tlsSection[active:pending]
	if !strings.Contains(activeSection, "tlsAction.textContent = 'Disable'") ||
		!strings.Contains(activeSection, "tlsAction.dataset.action = 'disable'") {
		t.Fatal("active routing does not retain its Disable recovery action")
	}
}
