package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func newDesktopV2PolicyServer(t *testing.T, bundle clientPolicyBundleV2) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/policy-bundle":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(bundle)
		case "/api/org/jwks":
			writeDesktopTestJWKS(w)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func cloneDesktopEnrollment(cfg *Config) *Config {
	snapshot := cfg.Snapshot()
	return &Config{
		Mode: snapshot.Mode, TenantURL: snapshot.TenantURL, TenantID: snapshot.TenantID,
		AppID: snapshot.AppID, DeviceID: snapshot.DeviceID, AuthToken: snapshot.AuthToken,
		RefreshToken: snapshot.RefreshToken, Email: snapshot.Email,
		ProxyAddr: snapshot.ProxyAddr, DashboardAddr: snapshot.DashboardAddr,
		path: cfg.path,
	}
}

func TestAuthenticatedV2PolicySurvivesRestartAndOfflineGateway(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	server := newDesktopV2PolicyServer(t, bundle)
	cfg := testAuthConfig(t, server.URL)

	initial := NewPolicyEnforcer(cfg)
	initial.syncOnce()
	if status := initial.Status(); !status.Ready || status.PolicySource != "gateway" {
		t.Fatalf("initial policy status = %+v", status)
	}
	if info, err := os.Stat(cfg.policyCachePath()); err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		t.Fatalf("persisted policy cache = (%v, %v)", info, err)
	}
	server.Close()

	restarted := NewPolicyEnforcer(cloneDesktopEnrollment(cfg))
	if err := restarted.RestoreLastKnownGood(); err != nil {
		t.Fatalf("restore persisted policy: %v", err)
	}
	status := restarted.Status()
	if !status.Ready || status.PolicySource != "persisted_lkg" ||
		status.PolicyVersion != bundle.PolicyVersion || status.BundleVersion != bundle.BundleVersion {
		t.Fatalf("restored policy status = %+v", status)
	}
	if verdict := restarted.EvaluateApplication("tenant.example.ai"); verdict == nil || !verdict.Blocked {
		t.Fatalf("restored policy was not enforced: %+v", verdict)
	}
}

func TestPersistedV2PolicyRejectsTamperingAndEnrollmentMismatch(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	server := newDesktopV2PolicyServer(t, bundle)
	cfg := testAuthConfig(t, server.URL)
	enforcer := NewPolicyEnforcer(cfg)
	enforcer.syncOnce()

	for _, tc := range []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "tenant", mutate: func(candidate *Config) { candidate.TenantID = "other-tenant" }},
		{name: "app", mutate: func(candidate *Config) { candidate.AppID = "other-app" }},
		{name: "device", mutate: func(candidate *Config) { candidate.DeviceID = "other-device" }},
		{name: "gateway", mutate: func(candidate *Config) { candidate.TenantURL = "http://127.0.0.1:9" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := cloneDesktopEnrollment(cfg)
			tc.mutate(candidate)
			if err := NewPolicyEnforcer(candidate).RestoreLastKnownGood(); err == nil ||
				!strings.Contains(err.Error(), "active enrollment") {
				t.Fatalf("mismatched enrollment restore error = %v", err)
			}
		})
	}

	raw, err := os.ReadFile(cfg.policyCachePath())
	if err != nil {
		t.Fatal(err)
	}
	var cached persistedPolicyBundle
	if err := json.Unmarshal(raw, &cached); err != nil {
		t.Fatal(err)
	}
	var cachedBundle clientPolicyBundleV2
	if err := json.Unmarshal(cached.Bundle, &cachedBundle); err != nil {
		t.Fatal(err)
	}
	signature := []byte(cachedBundle.EvidenceProof.Signature)
	if signature[0] == 'A' {
		signature[0] = 'B'
	} else {
		signature[0] = 'A'
	}
	cachedBundle.EvidenceProof.Signature = string(signature)
	cached.Bundle, _ = json.Marshal(cachedBundle)
	tampered, _ := json.Marshal(cached)
	if err := os.WriteFile(cfg.policyCachePath(), tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	restored := NewPolicyEnforcer(cloneDesktopEnrollment(cfg))
	if err := restored.RestoreLastKnownGood(); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered policy restore error = %v", err)
	}
	if status := restored.Status(); status.Ready {
		t.Fatalf("tampered policy became ready: %+v", status)
	}
}

func TestInvalidOnlineProofCannotReplacePersistedLastKnownGood(t *testing.T) {
	good := validDesktopPolicyBundle()
	bad := good
	bad.EvidenceProof = &clientEvidenceProof{
		Version: good.EvidenceProof.Version, KeyID: good.EvidenceProof.KeyID,
		Signature: strings.Repeat("A", len(good.EvidenceProof.Signature)),
	}
	var invalid atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/policy-bundle":
			bundle := good
			if invalid.Load() {
				bundle = bad
			}
			_ = json.NewEncoder(w).Encode(bundle)
		case "/api/org/jwks":
			writeDesktopTestJWKS(w)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	cfg := testAuthConfig(t, server.URL)
	enforcer := NewPolicyEnforcer(cfg)
	enforcer.syncOnce()
	before, err := os.ReadFile(cfg.policyCachePath())
	if err != nil {
		t.Fatal(err)
	}

	invalid.Store(true)
	enforcer.syncOnce()
	after, err := os.ReadFile(cfg.policyCachePath())
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("invalid online proof replaced the persisted last-known-good policy")
	}
	if status := enforcer.Status(); !status.Ready || status.SyncError == "" || status.BundleVersion != good.BundleVersion {
		t.Fatalf("last-known-good status after invalid proof = %+v", status)
	}
}

func TestEnrolledClientWithoutBundleCapturesAllWebTrafficForFailClosedEvaluation(t *testing.T) {
	cfg := &Config{
		Mode: "org", TenantURL: "https://gateway.example", TenantID: "tenant-a",
		AppID: "app-a", DeviceID: "device-a", ProxyAddr: "127.0.0.1:8400",
		DashboardAddr: "127.0.0.1:8401",
	}
	enforcer := NewPolicyEnforcer(cfg)
	if !enforcer.RequiresFullApplicationCoverage() {
		t.Fatal("enrolled client without a policy bundle did not require full web coverage")
	}
	if verdict := enforcer.EvaluateApplication("unknown.example"); verdict == nil || !verdict.Blocked ||
		verdict.Type != "policy_unavailable" {
		t.Fatalf("missing-policy verdict = %+v", verdict)
	}
	proxy := NewProxy(cfg, nil)
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)
	if !proxy.isAIHost("unknown.example") {
		t.Fatal("unknown web destination bypassed fail-closed proxy scope")
	}
	if proxy.isAIHost("gateway.example") {
		t.Fatal("policy recovery gateway was not excluded from fail-closed scope")
	}
	if proxy.isAIHost("gateway.webcook.app") {
		t.Fatal("production login and enrollment control plane was not excluded from fail-closed scope")
	}
	if !proxy.isAIHost("api.openai.com") {
		t.Fatal("AI provider traffic escaped fail-closed scope while recovery infrastructure was excluded")
	}
	pac := pacScriptForPolicy(
		cfg.GetProxyAddr(), proxy.PolicyDomains(), proxy.InfrastructureDomains(),
		proxy.RequiresFullApplicationCoverage(),
	)
	assertPACStructure(t, pac)
	bypass := strings.Index(pac, `host == "gateway.example"`)
	capture := strings.Index(pac, `url.substring(0, 6) == "https:"`)
	if bypass < 0 || capture < 0 || bypass > capture {
		t.Fatalf("recovery infrastructure is not evaluated before full fail-closed capture:\n%s", pac)
	}
	productionBypass := strings.Index(pac, `host == "gateway.webcook.app"`)
	providerCapture := strings.Index(pac, `url.substring(0, 6) == "https:"`)
	if productionBypass < 0 || providerCapture < 0 || productionBypass > providerCapture {
		t.Fatalf("production recovery control plane is not DIRECT before fail-closed capture:\n%s", pac)
	}
}

func TestProductionControlPlaneBypassSurvivesEnrollmentFailureStates(t *testing.T) {
	tests := []struct {
		name      string
		cfg       *Config
		syncError string
		wantFull  bool
	}{
		{name: "clean install", cfg: &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}},
		{name: "stale enrollment", cfg: &Config{Mode: "org", TenantURL: "https://retired-tenant.example", TenantID: "tenant-a", AppID: "app-a", DeviceID: "device-a", ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}, syncError: "stale enrollment", wantFull: true},
		{name: "unreachable tenant", cfg: &Config{Mode: "org", TenantURL: "https://unreachable-tenant.example", TenantID: "tenant-a", AppID: "app-a", DeviceID: "device-a", ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}, syncError: "connection refused", wantFull: true},
		{name: "policy decode failure", cfg: &Config{Mode: "org", TenantURL: "https://policy-tenant.example", TenantID: "tenant-a", AppID: "app-a", DeviceID: "device-a", ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}, syncError: "decode policy bundle", wantFull: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			proxy := NewProxy(tc.cfg, nil)
			if tc.syncError != "" {
				enforcer := NewPolicyEnforcer(tc.cfg)
				enforcer.syncError = tc.syncError
				proxy.SetEnforcer(enforcer)
				t.Cleanup(proxy.ClearEnforcer)
			}
			if got := proxy.RequiresFullInterceptionScope(); got != tc.wantFull {
				t.Fatalf("full interception = %v, want %v", got, tc.wantFull)
			}
			if proxy.isAIHost("gateway.webcook.app") {
				t.Fatal("login/signup/onboarding/recovery origin entered the data-plane proxy")
			}
			if !proxy.isAIHost("api.openai.com") {
				t.Fatal("AI provider traffic escaped the data-plane proxy")
			}
			pac := pacScriptForPolicy(tc.cfg.GetProxyAddr(), proxy.PolicyDomains(), proxy.InfrastructureDomains(), proxy.RequiresFullInterceptionScope())
			bypass := strings.Index(pac, `host == "gateway.webcook.app"`)
			proxyReturn := strings.Index(pac, `return "PROXY 127.0.0.1:8400";`)
			if bypass < 0 || proxyReturn < 0 || bypass > proxyReturn {
				t.Fatalf("recovery bypass does not precede provider capture:\n%s", pac)
			}
		})
	}
}

func TestMissingPolicyCacheIsDistinguishable(t *testing.T) {
	cfg := testAuthConfig(t, "http://127.0.0.1:9")
	err := NewPolicyEnforcer(cfg).RestoreLastKnownGood()
	if !errors.Is(err, errNoPersistedPolicyBundle) {
		t.Fatalf("missing cache error = %v", err)
	}
}
