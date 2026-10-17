package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
	"golang.org/x/crypto/bcrypt"
)

func superAdminTestConfig(t *testing.T, now func() time.Time) superAdminConfig {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("Correct-Horse-For-Tests-47!"), superAdminMinimumBcryptCost)
	if err != nil {
		t.Fatal(err)
	}
	return superAdminConfig{
		email:                 "owner@example.test",
		passwordHash:          hash,
		sessionSecret:         bytes.Repeat([]byte{0x5a}, 32),
		allowInsecureLoopback: true,
		sessionTTL:            30 * time.Minute,
		recoveryWindow:        7 * 24 * time.Hour,
		now:                   now,
		pricing: superAdminPricingCatalog{
			Version:       "test-catalog-v1",
			EffectiveDate: "2026-07-01",
			Assumptions:   []string{"test standard uncached non-batch pricing"},
			Sources:       []string{"https://example.test/pricing"},
			Entries: []superAdminPrice{
				{Provider: "Anthropic", Model: "claude-sonnet-test", InputUSDPerMillion: 3, OutputUSDPerMillion: 15},
				{Provider: "OpenAI", Model: "gpt-test", InputUSDPerMillion: 2, OutputUSDPerMillion: 8},
			},
		},
	}
}

func newSuperAdminHTTPTestServer(t *testing.T, cfg superAdminConfig) *demoServer {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	registry := NewOrgRegistry()
	if err := registry.Create(&OrgRecord{
		TenantID: "tenant-a", AppID: "app-tenant-a", AdminEmail: "tenant-admin@example.test",
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none", CreatedAt: cfg.now(),
	}); err != nil {
		t.Fatal(err)
	}
	stored, err := registry.LookupByTenant(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	tStore, err := tenant.NewMemoryStore([]*tenant.Tenant{buildTenantFromOrgRecord(stored)})
	if err != nil {
		t.Fatal(err)
	}
	srv := &demoServer{rt: &demoRuntime{
		orgSigner: signer, orgRegistry: registry, tStore: tStore,
		refreshStore: NewRefreshStore(), fleetStore: NewFleetStore(),
		individualProfiles: NewIndividualProfileStore(),
		auditHMACKey:       bytes.Repeat([]byte{0x42}, 32),
		roleMgr:            &roleManager{tenantRoles: map[string][]policy.Role{"tenant-a": defaultTenantRoles()}},
	}}
	srv.superAdmin = newSuperAdminService(srv, cfg)
	srv.http = &http.Server{Handler: withSecurityHeaders(withCORS(withRequestLimits(http.HandlerFunc(srv.handleSuperAdminAPI))))}
	return srv
}

func loginSuperAdminForTest(t *testing.T, srv *demoServer, tlsEnabled bool) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/super-admin/login",
		strings.NewReader(`{"email":"owner@example.test","password":"Correct-Horse-For-Tests-47!"}`))
	req.RemoteAddr = "127.0.0.1:41000"
	req.Host = "127.0.0.1"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1")
	if tlsEnabled {
		req.RemoteAddr = "203.0.113.7:41000"
		req.Host = "console.example.test"
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Origin", "https://console.example.test")
	}
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", res.Code, res.Body.String())
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	cookies := res.Result().Cookies()
	if len(cookies) != 1 || body.CSRFToken == "" {
		t.Fatalf("login cookies=%+v body=%s", cookies, res.Body.String())
	}
	return cookies[0], body.CSRFToken
}

func TestLoadSuperAdminConfigFailsClosed(t *testing.T) {
	t.Run("absent is disabled", func(t *testing.T) {
		t.Setenv(superAdminEmailEnv, "")
		t.Setenv(superAdminPasswordHashEnv, "")
		t.Setenv(superAdminSessionSecretEnv, "")
		t.Setenv(superAdminAllowInsecureLoopbackEnv, "")
		t.Setenv(superAdminPricingCatalogEnv, "")
		t.Setenv(superAdminRecoveryDaysEnv, "")
		cfg, enabled, err := loadSuperAdminConfig("127.0.0.1:0")
		if err != nil || enabled || cfg.email != "" || len(cfg.passwordHash) != 0 || len(cfg.sessionSecret) != 0 {
			t.Fatalf("cfg=%+v enabled=%t err=%v", cfg, enabled, err)
		}
	})

	t.Run("partial config is rejected", func(t *testing.T) {
		t.Setenv(superAdminEmailEnv, "owner@example.test")
		t.Setenv(superAdminPasswordHashEnv, "")
		t.Setenv(superAdminSessionSecretEnv, "")
		if _, _, err := loadSuperAdminConfig("127.0.0.1:0"); err == nil {
			t.Fatal("partial super-admin configuration was accepted")
		}
	})

	t.Run("auxiliary knob alone is rejected as incomplete intent", func(t *testing.T) {
		t.Setenv(superAdminEmailEnv, "")
		t.Setenv(superAdminPasswordHashEnv, "")
		t.Setenv(superAdminSessionSecretEnv, "")
		t.Setenv(superAdminRecoveryDaysEnv, "30")
		if _, _, err := loadSuperAdminConfig("127.0.0.1:0"); err == nil {
			t.Fatal("super-admin recovery-only configuration was silently treated as disabled")
		}
	})

	t.Run("weak hash and secret are rejected", func(t *testing.T) {
		t.Setenv(superAdminEmailEnv, "owner@example.test")
		t.Setenv(superAdminPasswordHashEnv, "plaintext-password")
		t.Setenv(superAdminSessionSecretEnv, hex.EncodeToString(bytes.Repeat([]byte{1}, 16)))
		if _, _, err := loadSuperAdminConfig("127.0.0.1:0"); err == nil {
			t.Fatal("plaintext password and short session secret were accepted")
		}
	})

	t.Run("low cost bcrypt hash is rejected", func(t *testing.T) {
		hash, err := bcrypt.GenerateFromPassword([]byte("Long-Enough-Password-47!"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(superAdminEmailEnv, "owner@example.test")
		t.Setenv(superAdminPasswordHashEnv, string(hash))
		t.Setenv(superAdminSessionSecretEnv, hex.EncodeToString(bytes.Repeat([]byte{2}, 32)))
		if _, _, err := loadSuperAdminConfig("127.0.0.1:0"); err == nil {
			t.Fatal("low-cost bcrypt password hash was accepted")
		}
	})

	t.Run("insecure mode is loopback bind only", func(t *testing.T) {
		hash, err := bcrypt.GenerateFromPassword([]byte("Long-Enough-Password-47!"), superAdminMinimumBcryptCost)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv(superAdminEmailEnv, "owner@example.test")
		t.Setenv(superAdminPasswordHashEnv, string(hash))
		t.Setenv(superAdminSessionSecretEnv, hex.EncodeToString(bytes.Repeat([]byte{2}, 32)))
		t.Setenv(superAdminAllowInsecureLoopbackEnv, "1")
		if _, _, err := loadSuperAdminConfig("0.0.0.0:8080"); err == nil {
			t.Fatal("loopback-only insecure cookie mode accepted a public bind")
		}
		cfg, enabled, err := loadSuperAdminConfig("127.0.0.1:0")
		if err != nil || !enabled || !cfg.allowInsecureLoopback {
			t.Fatalf("loopback config enabled=%t insecure=%t err=%v", enabled, cfg.allowInsecureLoopback, err)
		}
	})
}

func TestSuperAdminLoginSessionAndIsolation(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)

	login := httptest.NewRequest(http.MethodPost, "/api/super-admin/login",
		strings.NewReader(`{"email":"owner@example.test","password":"Correct-Horse-For-Tests-47!"}`))
	login.RemoteAddr = "127.0.0.1:41000"
	login.Host = "127.0.0.1"
	login.Header.Set("Content-Type", "application/json")
	login.Header.Set("Origin", "http://127.0.0.1")
	loginRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(loginRes, login)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", loginRes.Code, loginRes.Body.String())
	}
	if cache := loginRes.Header().Get("Cache-Control"); cache != "no-store" {
		t.Fatalf("login Cache-Control=%q", cache)
	}
	cookies := loginRes.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode ||
		cookies[0].Path != "/" || cookies[0].Secure || cookies[0].MaxAge != int(cfg.sessionTTL.Seconds()) {
		t.Fatalf("development session cookie is not hardened as expected: %+v", cookies)
	}
	var loginBody struct {
		OK        bool      `json:"ok"`
		CSRFToken string    `json:"csrf_token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &loginBody); err != nil {
		t.Fatal(err)
	}
	if !loginBody.OK || loginBody.CSRFToken == "" || !loginBody.ExpiresAt.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("login response=%+v", loginBody)
	}
	for _, forbidden := range []string{"password", "password_hash", "session_secret", "session_token"} {
		if strings.Contains(strings.ToLower(loginRes.Body.String()), forbidden) {
			t.Fatalf("login JSON exposed %q: %s", forbidden, loginRes.Body.String())
		}
	}

	ordinaryAdmin, err := srv.rt.orgSigner.Sign("tenant-admin@example.test", "tenant-a", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	ordinaryReq := httptest.NewRequest(http.MethodGet, "/api/super-admin/overview", nil)
	ordinaryReq.Header.Set("Authorization", "Bearer "+ordinaryAdmin)
	ordinaryRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(ordinaryRes, ordinaryReq)
	if ordinaryRes.Code != http.StatusUnauthorized {
		t.Fatalf("ordinary tenant admin status=%d body=%s", ordinaryRes.Code, ordinaryRes.Body.String())
	}

	sessionReq := httptest.NewRequest(http.MethodGet, "/api/super-admin/session", nil)
	sessionReq.Host = "127.0.0.1"
	sessionReq.RemoteAddr = "127.0.0.1:41000"
	sessionReq.AddCookie(cookies[0])
	sessionRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(sessionRes, sessionReq)
	if sessionRes.Code != http.StatusOK || !strings.Contains(sessionRes.Body.String(), loginBody.CSRFToken) {
		t.Fatalf("session status=%d body=%s", sessionRes.Code, sessionRes.Body.String())
	}

	badLogout := httptest.NewRequest(http.MethodPost, "/api/super-admin/logout", nil)
	badLogout.Host = "127.0.0.1"
	badLogout.AddCookie(cookies[0])
	badLogout.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	badLogout.Header.Set("Origin", "https://evil.example")
	badLogoutRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(badLogoutRes, badLogout)
	if badLogoutRes.Code != http.StatusForbidden {
		t.Fatalf("cross-origin logout status=%d body=%s", badLogoutRes.Code, badLogoutRes.Body.String())
	}

	logout := httptest.NewRequest(http.MethodPost, "/api/super-admin/logout", nil)
	logout.Host = "127.0.0.1"
	logout.RemoteAddr = "127.0.0.1:41000"
	logout.AddCookie(cookies[0])
	logout.Header.Set("X-CSRF-Token", loginBody.CSRFToken)
	logout.Header.Set("Origin", "http://127.0.0.1")
	logoutRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(logoutRes, logout)
	if logoutRes.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%s", logoutRes.Code, logoutRes.Body.String())
	}
	cleared := logoutRes.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge >= 0 {
		t.Fatalf("logout did not clear session cookie: %+v", cleared)
	}
}

func TestSuperAdminLoginUsesGenericFailuresAndRateLimit(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)

	for i := 0; i < superAdminLoginAttemptsPerMinute+1; i++ {
		body := `{"email":"missing@example.test","password":"wrong-password"}`
		req := httptest.NewRequest(http.MethodPost, "/api/super-admin/login", strings.NewReader(body))
		req.RemoteAddr = "203.0.113.8:42000"
		req.Host = "console.example.test"
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://console.example.test")
		res := httptest.NewRecorder()
		srv.http.Handler.ServeHTTP(res, req)
		want := http.StatusUnauthorized
		if i == superAdminLoginAttemptsPerMinute {
			want = http.StatusTooManyRequests
		}
		if res.Code != want {
			t.Fatalf("attempt %d status=%d want=%d body=%s", i+1, res.Code, want, res.Body.String())
		}
		if i < superAdminLoginAttemptsPerMinute && strings.TrimSpace(res.Body.String()) != `{"error":"invalid credentials"}` {
			t.Fatalf("attempt %d non-generic body=%s", i+1, res.Body.String())
		}
	}
}

func TestSuperAdminRejectsExpiredTamperedWrongAudienceAndAmbiguousSessions(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	cookie, _ := loginSuperAdminForTest(t, srv, false)

	requestSession := func(cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/super-admin/session", nil)
		req.Host = "127.0.0.1"
		req.RemoteAddr = "127.0.0.1:41000"
		for _, candidate := range cookies {
			req.AddCookie(candidate)
		}
		res := httptest.NewRecorder()
		srv.http.Handler.ServeHTTP(res, req)
		return res
	}

	tampered := *cookie
	if tampered.Value[0] == 'A' {
		tampered.Value = "B" + tampered.Value[1:]
	} else {
		tampered.Value = "A" + tampered.Value[1:]
	}
	if res := requestSession(&tampered); res.Code != http.StatusUnauthorized {
		t.Fatalf("tampered session status=%d body=%s", res.Code, res.Body.String())
	}

	valid, _, err := srv.superAdmin.issueSession(cfg.email)
	if err != nil {
		t.Fatal(err)
	}
	valid.Audience = "wcf://tenant-admin"
	wrongAudienceRaw, err := srv.superAdmin.sealSession(valid)
	if err != nil {
		t.Fatal(err)
	}
	wrongAudience := &http.Cookie{Name: superAdminDevelopmentCookieName, Value: wrongAudienceRaw}
	if res := requestSession(wrongAudience); res.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-audience session status=%d body=%s", res.Code, res.Body.String())
	}

	duplicate := *cookie
	if res := requestSession(cookie, &duplicate); res.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate session cookie status=%d body=%s", res.Code, res.Body.String())
	}

	now = now.Add(cfg.sessionTTL + time.Second)
	if res := requestSession(cookie); res.Code != http.StatusUnauthorized {
		t.Fatalf("expired session status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestSuperAdminSessionEndpointRotatesOlderSession(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	original, _ := loginSuperAdminForTest(t, srv, false)
	now = now.Add(11 * time.Minute)

	refresh := httptest.NewRequest(http.MethodGet, "/api/super-admin/session", nil)
	refresh.Host = "127.0.0.1"
	refresh.RemoteAddr = "127.0.0.1:41000"
	refresh.AddCookie(original)
	refreshRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(refreshRes, refresh)
	if refreshRes.Code != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", refreshRes.Code, refreshRes.Body.String())
	}
	rotated := refreshRes.Result().Cookies()
	if len(rotated) != 1 || rotated[0].Value == original.Value {
		t.Fatalf("older session was not rotated: %+v", rotated)
	}

	replay := httptest.NewRequest(http.MethodGet, "/api/super-admin/session", nil)
	replay.Host = "127.0.0.1"
	replay.RemoteAddr = "127.0.0.1:41000"
	replay.AddCookie(original)
	replayRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(replayRes, replay)
	if replayRes.Code != http.StatusUnauthorized {
		t.Fatalf("rotated session replay status=%d body=%s", replayRes.Code, replayRes.Body.String())
	}
}

func TestSuperAdminSessionCannotSurviveServiceRestart(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	first := newSuperAdminHTTPTestServer(t, cfg)
	cookie, _ := loginSuperAdminForTest(t, first, false)

	restarted := newSuperAdminHTTPTestServer(t, cfg)
	req := httptest.NewRequest(http.MethodGet, "/api/super-admin/session", nil)
	req.Host = "127.0.0.1"
	req.RemoteAddr = "127.0.0.1:41000"
	req.AddCookie(cookie)
	res := httptest.NewRecorder()
	restarted.http.Handler.ServeHTTP(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("pre-restart session status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestOrgLifecycleRevokesExistingGatewayAdminSessionImmediately(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	oldToken, err := srv.rt.orgSigner.Sign("tenant-admin@example.test", "tenant-a", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	legacyAdminToken, err := srv.rt.orgSigner.Sign("tenant-admin@example.test", "admin", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	// Anchor the lifecycle cutoff after both real-clock JWTs are minted. Under
	// the race detector, bcrypt setup can span several whole seconds, so a
	// cutoff derived from the earlier fixture clock can accidentally predate
	// the tokens and make this revocation assertion nondeterministic.
	deletedAt := time.Now().UTC().Add(time.Second)
	if _, err := srv.rt.orgRegistry.scheduleDeleteMemory(
		context.Background(), "tenant-a", "deleted-app-a", 1, deletedAt,
		deletedAt.Add(cfg.recoveryWindow), bytes.Repeat([]byte{0x41}, 32), "requested by platform owner",
	); err != nil {
		t.Fatal(err)
	}
	request := func() error {
		req := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id=tenant-a", nil)
		req.Header.Set("Authorization", "Bearer "+oldToken)
		_, err := srv.authOnboardingUser(req)
		return err
	}
	if err := request(); err == nil {
		t.Fatal("pre-deletion gateway session remained valid while deletion was pending")
	}
	if _, err := srv.rt.orgRegistry.restoreMemory(
		context.Background(), "tenant-a", "restored-app-a", 2, deletedAt.Add(time.Second),
	); err != nil {
		t.Fatal(err)
	}
	if err := request(); err == nil {
		t.Fatal("pre-deletion gateway session revived after restore")
	}
	legacyReq := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id=tenant-a", nil)
	legacyReq.Header.Set("Authorization", "Bearer "+legacyAdminToken)
	if _, err := srv.authenticateControlPlane(legacyReq); err == nil {
		t.Fatal("pre-deletion legacy aifw://admin session revived after restore")
	}
}

func TestSuperAdminLoginEnforcesTransportContentTypeAndBodyLimit(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)

	textReq := httptest.NewRequest(http.MethodPost, "/api/super-admin/login",
		strings.NewReader(`{"email":"owner@example.test","password":"Correct-Horse-For-Tests-47!"}`))
	textReq.Host = "127.0.0.1"
	textReq.RemoteAddr = "127.0.0.1:41000"
	textReq.Header.Set("Content-Type", "text/plain")
	textReq.Header.Set("Origin", "http://127.0.0.1")
	textRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(textRes, textReq)
	if textRes.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text login status=%d body=%s", textRes.Code, textRes.Body.String())
	}

	largeReq := httptest.NewRequest(http.MethodPost, "/api/super-admin/login",
		strings.NewReader(strings.Repeat("x", int(maxDemoRequestBodyBytes)+1)))
	largeReq.Host = "127.0.0.1"
	largeReq.RemoteAddr = "127.0.0.1:41000"
	largeReq.Header.Set("Content-Type", "application/json")
	largeReq.Header.Set("Origin", "http://127.0.0.1")
	largeRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(largeRes, largeReq)
	if largeRes.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large login status=%d body=%s", largeRes.Code, largeRes.Body.String())
	}

	secureCookie, _ := loginSuperAdminForTest(t, srv, true)
	if !secureCookie.Secure || secureCookie.Name != superAdminSecureCookieName ||
		!secureCookie.HttpOnly || secureCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("TLS session cookie is not secure: %+v", secureCookie)
	}
}

func TestEstimateSuperAdminCostsUsesOnlyExactProviderModelPrices(t *testing.T) {
	catalog := superAdminTestConfig(t, time.Now).pricing
	events := []UsageEvent{
		{TenantID: "tenant-a", Provider: "Anthropic", Model: "claude-sonnet-test", InputTokens: 1_000_000, OutputTokens: 1_000_000},
		{TenantID: "tenant-a", Provider: "OpenAI", Model: "gpt-test", InputTokens: 500_000, OutputTokens: 500_000},
		{TenantID: "tenant-a", Provider: "Google", Model: "claude-sonnet-test", InputTokens: 700, OutputTokens: 300},
		{TenantID: "tenant-a", Provider: "Anthropic", Model: "unknown-model", InputTokens: 400, OutputTokens: 600},
	}
	got := estimateSuperAdminCosts(events, catalog)
	if got.EstimatedUSD != 23 || got.PricedInputTokens != 1_500_000 || got.PricedOutputTokens != 1_500_000 {
		t.Fatalf("priced cost=%+v", got)
	}
	if got.UnpricedInputTokens != 1_100 || got.UnpricedOutputTokens != 900 || len(got.UnpricedModels) != 2 {
		t.Fatalf("unpriced coverage=%+v", got)
	}
	if !got.Estimated || got.Formula == "" || got.CatalogVersion != "test-catalog-v1" ||
		got.CatalogEffectiveDate != "2026-07-01" || got.CoverageStatus != "partial" ||
		got.CoverageComplete || got.PricedTokenCoveragePercent <= 99.9 {
		t.Fatalf("cost provenance=%+v", got)
	}
}

func TestEstimateSuperAdminCostsNeverPresentsUnpricedUsageAsZeroCost(t *testing.T) {
	catalog := defaultSuperAdminPricingCatalog()
	got := estimateSuperAdminCosts([]UsageEvent{{
		Provider: "Unknown", Model: "unknown-model", InputTokens: 400, OutputTokens: 600,
	}}, catalog)
	if got.Estimated || got.CoverageStatus != "unpriced" || got.CoverageComplete ||
		got.PricedTokenCoveragePercent != 0 || got.UnpricedInputTokens != 400 ||
		got.UnpricedOutputTokens != 600 || len(got.Assumptions) == 0 || len(got.PricingSources) == 0 {
		t.Fatalf("all-unpriced estimate was presented inaccurately: %+v", got)
	}
}

func TestSuperAdminRateLimiterPrunesAndCapsAttackerKeys(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	limiter := newIPRateLimiter(5, func() time.Time { return now })
	limiter.maxEntries = 3
	for _, key := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		if !limiter.allow(key) {
			t.Fatalf("initial key %s was rejected", key)
		}
	}
	overflowAllowed := limiter.allow("198.51.100.4")
	if overflowAllowed || len(limiter.windows) != 3 {
		t.Fatalf("limiter exceeded cap: allowed=%t entries=%d", overflowAllowed, len(limiter.windows))
	}
	for attempt := 1; attempt < 5; attempt++ {
		if !limiter.allow("198.51.100.1") {
			t.Fatalf("attempt %d was rejected before 5/min", attempt+1)
		}
	}
	if limiter.allow("198.51.100.1") {
		t.Fatal("sixth attempt in one minute was accepted")
	}
	now = now.Add(time.Minute)
	if !limiter.allow("203.0.113.9") || len(limiter.windows) != 1 {
		t.Fatalf("expired keys were not pruned: entries=%d", len(limiter.windows))
	}
}

func TestSuperAdminPageIsEmbeddedAndNoStore(t *testing.T) {
	srv := &demoServer{}
	res := httptest.NewRecorder()
	srv.handleSuperAdminPage(res, httptest.NewRequest(http.MethodGet, "/super-admin", nil))
	if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" ||
		res.Header().Get("X-Frame-Options") != "DENY" ||
		!strings.Contains(res.Body.String(), "Tenant flight board") ||
		!strings.Contains(res.Body.String(), "/api/super-admin/overview") {
		t.Fatalf("super-admin page status=%d headers=%v", res.Code, res.Header())
	}
	csp := res.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") ||
		!strings.Contains(csp, "font-src 'self'") ||
		!strings.Contains(csp, "frame-ancestors 'none'") ||
		strings.Contains(csp, "script-src 'unsafe-inline'") ||
		strings.Contains(csp, "script-src *") {
		t.Fatalf("super-admin CSP is too broad: %q", csp)
	}
	noncePattern := regexp.MustCompile(`<script nonce="([A-Za-z0-9_-]+)">`)
	match := noncePattern.FindStringSubmatch(res.Body.String())
	if len(match) != 2 || !strings.Contains(csp, "script-src 'nonce-"+match[1]+"'") ||
		!strings.Contains(res.Body.String(), `<style nonce="`+match[1]+`">`) ||
		!strings.Contains(res.Body.String(), `<link nonce="`+match[1]+`" rel="stylesheet" href="/assets/brand.css?v=1">`) ||
		strings.Contains(res.Body.String(), "{{SUPER_ADMIN_NONCE}}") {
		t.Fatalf("super-admin nonce wiring is invalid: csp=%q", csp)
	}
	second := httptest.NewRecorder()
	srv.handleSuperAdminPage(second, httptest.NewRequest(http.MethodGet, "/super-admin", nil))
	secondMatch := noncePattern.FindStringSubmatch(second.Body.String())
	if len(secondMatch) != 2 || secondMatch[1] == match[1] {
		t.Fatalf("super-admin page nonce was not unique per response: first=%q second=%q", match, secondMatch)
	}
	methodRes := httptest.NewRecorder()
	srv.handleSuperAdminPage(methodRes, httptest.NewRequest(http.MethodPost, "/super-admin", nil))
	if methodRes.Code != http.StatusMethodNotAllowed {
		t.Fatalf("super-admin POST status=%d", methodRes.Code)
	}
}
