package main

import (
	"net/http"
	"net/http/httptest"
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

func TestDashboardSecurityRequiresCSRFForAPI(t *testing.T) {
	h, d := testDashboardSecurityHandler()

	req := httptest.NewRequest(http.MethodGet, "http://localhost:8401/api/status", nil)
	req.Host = "localhost:8401"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing csrf status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	req = httptest.NewRequest(http.MethodGet, "http://localhost:8401/api/status", nil)
	req.Host = "localhost:8401"
	req.Header.Set(dashboardCSRFHeader, d.csrfToken)
	req.AddCookie(&http.Cookie{Name: dashboardCSRFCookie, Value: d.csrfToken})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid csrf status = %d, want %d", rec.Code, http.StatusNoContent)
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
