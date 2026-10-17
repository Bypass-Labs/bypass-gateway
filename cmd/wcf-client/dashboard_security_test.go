package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func testDashboardSecurityHandler() (http.Handler, *Dashboard) {
	d := &Dashboard{csrfToken: "test-csrf-token"}
	h := d.withLocalDashboardSecurity(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	return h, d
}

func testDashboardAuthCallback(t *testing.T) (*Dashboard, *Config) {
	t.Helper()
	cfg := &Config{
		Mode:          "selfserve",
		GatewayURL:    "https://gateway.example",
		DashboardAddr: "localhost:8401",
		path:          filepath.Join(t.TempDir(), "client-config.json"),
	}
	return &Dashboard{cfg: cfg}, cfg
}

func TestDashboardSecurityRejectsCrossOriginAPI(t *testing.T) {
	h, _ := testDashboardSecurityHandler()
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8401/api/status", nil)
	req.Host = "localhost:8401"
	req.Header.Set("Origin", "https://evil.example")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want empty", got)
	}
}

func TestDashboardSecurityRejectsCrossSiteFetchMetadata(t *testing.T) {
	h, _ := testDashboardSecurityHandler()
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8401/api/status", nil)
	req.Host = "localhost:8401"
	req.Header.Set("Sec-Fetch-Site", "cross-site")

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestDashboardSecurityAllowsLocalReadOnlyWatchersWithoutCSRF(t *testing.T) {
	h, d := testDashboardSecurityHandler()

	for _, path := range []string{
		"/api/status", "/api/requests", "/api/stats", "/api/stats/providers", "/api/stats/timeline",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8401"+path, nil)
		req.Host = "localhost:8401"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("local watcher %s = %d, want %d", path, rec.Code, http.StatusNoContent)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "http://localhost:8401/api/mode", nil)
	req.Host = "localhost:8401"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mutation without csrf status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	req = httptest.NewRequest(http.MethodPost, "http://localhost:8401/api/mode", nil)
	req.Host = "localhost:8401"
	req.Header.Set(dashboardCSRFHeader, d.csrfToken)
	req.AddCookie(&http.Cookie{Name: dashboardCSRFCookie, Value: d.csrfToken})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("mutation with csrf status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestDashboardSecurityRejectsCrossSiteReadOnlyData(t *testing.T) {
	h, _ := testDashboardSecurityHandler()
	for _, path := range []string{"/api/requests", "/api/stats"} {
		for _, header := range []string{"origin", "fetch-metadata"} {
			req := httptest.NewRequest(http.MethodGet, "http://localhost:8401"+path, nil)
			req.Host = "localhost:8401"
			if header == "origin" {
				req.Header.Set("Origin", "https://evil.example")
			} else {
				req.Header.Set("Sec-Fetch-Site", "cross-site")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s status = %d, want %d", path, header, rec.Code, http.StatusForbidden)
			}
		}
	}
}

func TestDashboardStatusReturnsJSONRegardlessOfEnrollment(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enrolled  bool
		wantState string
	}{
		{name: "not enrolled", wantState: `"enrolled":false`},
		{name: "enrolled", enrolled: true, wantState: `"enrolled":true`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				ProxyAddr: "127.0.0.1:18400", DashboardAddr: "127.0.0.1:18401",
				path: filepath.Join(t.TempDir(), "client-config.json"),
			}
			if tc.enrolled {
				cfg.Mode = "org"
				cfg.TenantURL = "https://tenant.example"
				cfg.AppID = "app-1"
				cfg.AuthToken = "token"
			}
			d := NewDashboard(cfg, NewProxy(cfg, nil))
			d.routingHooks = (&dashboardRoutingHarness{routing: readyDashboardRoutingHealth(), trusted: true}).hooks()

			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18401/api/status", nil)
			req.Host = "127.0.0.1:18401"
			rec := httptest.NewRecorder()
			d.server.Handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != "application/json" {
				t.Fatalf("content type = %q, want application/json", got)
			}
			if !strings.Contains(rec.Body.String(), tc.wantState) {
				t.Fatalf("response missing %s: %s", tc.wantState, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), `"app_id"`) || strings.Contains(rec.Body.String(), "app-1") {
				t.Fatalf("status response exposed the enrollment App ID: %s", rec.Body.String())
			}
		})
	}
}

func TestDashboardReadOnlyDataReturnsJSONWithoutCSRF(t *testing.T) {
	cfg := &Config{
		ProxyAddr: "127.0.0.1:18400", DashboardAddr: "127.0.0.1:18401",
		path: filepath.Join(t.TempDir(), "client-config.json"),
	}
	d := NewDashboard(cfg, NewProxy(cfg, nil))
	for _, path := range []string{"/api/requests", "/api/stats", "/api/stats/providers", "/api/stats/timeline"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18401"+path, nil)
		req.Host = "127.0.0.1:18401"
		rec := httptest.NewRecorder()
		d.server.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s = %d content-type %q body=%s", path, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
	}
}

func TestDashboardSecurityExemptsHealthAndPAC(t *testing.T) {
	h, _ := testDashboardSecurityHandler()
	for _, path := range []string{"/api/health", "/proxy.pac"} {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8401"+path, nil)
		req.Host = "localhost:8401"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s status = %d, want %d", path, rec.Code, http.StatusNoContent)
		}
		if setCookie := rec.Header().Get("Set-Cookie"); !strings.Contains(setCookie, dashboardCSRFCookie+"=") {
			t.Fatalf("%s missing csrf cookie: %q", path, setCookie)
		}
	}
}

func TestConfigDefaultsDashboardToLoopback(t *testing.T) {
	cfg := &Config{}
	cfg.ApplyDefaults()
	if cfg.DashboardAddr != "127.0.0.1:8401" {
		t.Fatalf("DashboardAddr = %q, want 127.0.0.1:8401", cfg.DashboardAddr)
	}
}

func TestSafeDashboardListenAddrRejectsPublicBind(t *testing.T) {
	t.Setenv("WCF_ALLOW_PUBLIC_DASHBOARD", "")
	if got := safeDashboardListenAddr("0.0.0.0:9000"); got != "127.0.0.1:9000" {
		t.Fatalf("addr = %q, want 127.0.0.1:9000", got)
	}
	if got := safeDashboardListenAddr(":9001"); got != "127.0.0.1:9001" {
		t.Fatalf("addr = %q, want 127.0.0.1:9001", got)
	}
	if got := safeDashboardListenAddr("192.168.1.20:9002"); got != "127.0.0.1:9002" {
		t.Fatalf("addr = %q, want 127.0.0.1:9002", got)
	}
}

func TestSafeDashboardListenAddrAllowsExplicitUnsafeBind(t *testing.T) {
	t.Setenv("WCF_ALLOW_PUBLIC_DASHBOARD", "1")
	if got := safeDashboardListenAddr("0.0.0.0:9000"); got != "0.0.0.0:9000" {
		t.Fatalf("addr = %q, want 0.0.0.0:9000", got)
	}
}

func TestSafeDashboardListenAddrAllowsLoopback(t *testing.T) {
	t.Setenv("WCF_ALLOW_PUBLIC_DASHBOARD", "")
	for _, addr := range []string{"127.0.0.1:8401", "localhost:8401", "[::1]:8401"} {
		if got := safeDashboardListenAddr(addr); got != addr {
			t.Fatalf("addr = %q, want %q", got, addr)
		}
	}
}

func TestSafeProxyListenAddrRequiresExplicitPublicOptIn(t *testing.T) {
	t.Setenv("WCF_ALLOW_PUBLIC_PROXY", "")
	for _, addr := range []string{"0.0.0.0:8400", ":8400", "10.0.0.5:8400", "proxy.lan:8400"} {
		if got := safeProxyListenAddr(addr); got != "127.0.0.1:8400" {
			t.Fatalf("safeProxyListenAddr(%q) = %q, want loopback", addr, got)
		}
	}

	t.Setenv("WCF_ALLOW_PUBLIC_PROXY", "1")
	if got := safeProxyListenAddr("0.0.0.0:8400"); got != "0.0.0.0:8400" {
		t.Fatalf("explicit public proxy addr = %q", got)
	}
}

func TestDashboardAuthCallbackRejectsMissingState(t *testing.T) {
	d, cfg := testDashboardAuthCallback(t)
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8401/auth/callback?token=tok&email=user@example.com", nil)
	rec := httptest.NewRecorder()

	d.handleAuthCallback(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if got := cfg.GetAuthToken(); got != "" {
		t.Fatalf("auth token = %q, want empty", got)
	}
}

func TestDashboardAuthCallbackConsumesStateOnce(t *testing.T) {
	d, cfg := testDashboardAuthCallback(t)
	state := d.issueAuthState()

	req := httptest.NewRequest(http.MethodGet, "http://localhost:8401/auth/callback?state="+state+"&token=tok&email=user@example.com", nil)
	rec := httptest.NewRecorder()
	d.handleAuthCallback(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("first status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if got := cfg.GetAuthToken(); got != "tok" {
		t.Fatalf("auth token = %q, want tok", got)
	}
	if !strings.Contains(rec.Body.String(), "verify policy, routing, and inspection readiness") {
		t.Fatal("authentication success response claims protection before readiness is verified")
	}

	req = httptest.NewRequest(http.MethodGet, "http://localhost:8401/auth/callback?state="+state+"&token=second&email=user@example.com", nil)
	rec = httptest.NewRecorder()
	d.handleAuthCallback(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("replay status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if got := cfg.GetAuthToken(); got != "tok" {
		t.Fatalf("auth token after replay = %q, want tok", got)
	}
}

func TestSelfServeLoginEndpointIssuesCallbackState(t *testing.T) {
	originalOpenBrowser := openBrowser
	t.Cleanup(func() { openBrowser = originalOpenBrowser })
	var openedURL string
	openBrowser = func(target string) error {
		if openedURL != "" {
			t.Fatal("login opened more than one browser")
		}
		openedURL = target
		return nil
	}

	cfg := &Config{
		Mode:          "selfserve",
		GatewayURL:    "https://gateway.example",
		DashboardAddr: "127.0.0.1:8401",
	}
	d := &Dashboard{cfg: cfg}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8401/api/selfserve-login", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()

	d.handleSelfServeLogin(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	login, err := url.Parse(openedURL)
	if err != nil || login.Scheme != "https" || login.Host != "gateway.example" || login.Path != "/login" {
		t.Fatalf("opened login URL = %q, parse error = %v", openedURL, err)
	}
	callback, err := url.Parse(login.Query().Get("callback"))
	if err != nil || callback.Scheme != "http" || callback.Host != "127.0.0.1:8401" || callback.Path != "/auth/callback" {
		t.Fatalf("login callback = %q, parse error = %v", login.Query().Get("callback"), err)
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if len(d.authStates) != 1 {
		t.Fatalf("issued auth states = %d, want 1", len(d.authStates))
	}
	for state := range d.authStates {
		if len(state) != 32 {
			t.Fatalf("issued state length = %d, want 32", len(state))
		}
		if got := callback.Query().Get("state"); got != state {
			t.Fatalf("callback state = %q, want issued state %q", got, state)
		}
	}
}

func TestSetupHTMLAttachesCSRFTokenToLocalAPIRequests(t *testing.T) {
	html := string(setupHTML)
	for _, want := range []string{
		"wcf_csrf=([^;]+)",
		"url.origin === window.location.origin",
		"url.pathname.indexOf('/api/') === 0",
		"headers.set('X-WCF-CSRF', token)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("setup HTML does not contain CSRF request guard %q", want)
		}
	}
}

func TestSetupSelfServeAuthUsesStateIssuingAPI(t *testing.T) {
	html := string(setupHTML)
	start := strings.Index(html, "async function doSelfserveAuth()")
	if start < 0 {
		t.Fatal("could not locate setup self-serve auth function")
	}
	end := strings.Index(html[start:], "async function doOrgConnect()")
	if end < 0 {
		t.Fatal("could not locate end of setup self-serve auth function")
	}
	selfServeAuth := html[start : start+end]

	if !strings.Contains(selfServeAuth, "postJSON('/api/selfserve-login', {})") {
		t.Fatal("setup self-serve auth does not delegate login to the state-issuing API")
	}
	for _, forbidden := range []string{"/auth/callback", "window.open("} {
		if strings.Contains(selfServeAuth, forbidden) {
			t.Errorf("setup self-serve auth still constructs a state-less browser flow: contains %q", forbidden)
		}
	}
}

func TestFailedDashboardEnrollmentDoesNotReplaceActiveTarget(t *testing.T) {
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "rejected", http.StatusForbidden)
	}))
	defer gateway.Close()

	cfg := &Config{
		Mode:         "org",
		TenantURL:    "https://active.example",
		AppID:        "active-app",
		AuthToken:    "active-access-token",
		RefreshToken: "active-refresh-token",
		Email:        "active@example.com",
		path:         filepath.Join(t.TempDir(), "client-config.json"),
	}
	d := &Dashboard{cfg: cfg}
	body := fmt.Sprintf(`{"tenant_url":%q,"app_id":"candidate-app"}`, gateway.URL)
	req := httptest.NewRequest(http.MethodPost, "/api/enroll", strings.NewReader(body))
	rec := httptest.NewRecorder()

	d.handleEnroll(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	snap := cfg.Snapshot()
	if snap.TenantURL != "https://active.example" || snap.AppID != "active-app" {
		t.Fatalf("failed enrollment replaced active target: tenant=%q app=%q", snap.TenantURL, snap.AppID)
	}
	if snap.AuthToken != "active-access-token" || snap.RefreshToken != "active-refresh-token" || snap.Email != "active@example.com" {
		t.Fatalf("failed enrollment replaced active credentials: %+v", snap)
	}
}

func TestDashboardJSONRejectsUnknownTrailingAndOversizedBodies(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"mode":"guest","extra":true}`},
		{name: "trailing object", body: `{"mode":"guest"}{}`},
		{name: "oversized", body: `{"mode":"guest","padding":"` + strings.Repeat("x", int(maxDashboardRequestBodyBytes)) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{path: filepath.Join(t.TempDir(), "client-config.json")}
			d := &Dashboard{cfg: cfg}
			handler := withDashboardRequestLimits(http.HandlerFunc(d.handleMode))
			req := httptest.NewRequest(http.MethodPost, "/api/mode", strings.NewReader(tc.body))
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if cfg.GetMode() != "" {
				t.Fatalf("invalid request changed mode to %q", cfg.GetMode())
			}
		})
	}
}

func TestDashboardEscapesRemoteErrorsBeforeRenderingHTML(t *testing.T) {
	html := string(dashboardHTML)
	for _, want := range []string{
		"esc(data.error || 'Login failed')",
		`msg.innerHTML = '<div class="msg err">' + esc(message) + '</div>'`,
		"showEnrollmentError(msg, fields, invalid, data.error || 'Enrollment failed')",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard HTML does not escape dynamic error expression %q", want)
		}
	}
}

func TestDashboardStatusPollingSuppressesOverlappingRequests(t *testing.T) {
	html := string(dashboardHTML)
	for _, want := range []string{
		"let statusFetchInFlight = false;",
		"if (statusFetchInFlight) return;",
		"statusFetchInFlight = true;",
		"finally {\n    statusFetchInFlight = false;",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard status polling is missing overlap guard %q", want)
		}
	}
}

func TestManualSetupGuideUsesEnvironmentAwareProxyFallback(t *testing.T) {
	html := string(dashboardHTML)
	for _, want := range []string{
		"System routing is the default.",
		`export NO_PROXY="localhost,127.0.0.1,::1"`,
		"python3 -m certifi",
		"npm install undici",
		"import { EnvHttpProxyAgent, setGlobalDispatcher } from \"undici\";",
		"setGlobalDispatcher(new EnvHttpProxyAgent());",
		"NODE_EXTRA_CA_CERTS is active",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("manual setup guide missing %q", want)
		}
	}
	if strings.Contains(html, "new ProxyAgent(process.env.HTTPS_PROXY)") {
		t.Fatal("manual setup guide must honor HTTP_PROXY, HTTPS_PROXY, and NO_PROXY through EnvHttpProxyAgent")
	}
}
