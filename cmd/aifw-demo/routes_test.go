package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/dashboard"
)

// newMinimalServer creates a demoServer with an empty runtime suitable for
// testing HTTP handlers that don't touch the policy engine or LLM.
func newMinimalServer(t *testing.T) *demoServer {
	t.Helper()
	rt := &demoRuntime{}
	srv, err := newDemoServer("127.0.0.1:0", rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.lis.Close() })
	return srv
}

func TestRoute_Index_ReturnsHTML(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	srv.handleIndex(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type=%q", ct)
	}
	if w.Body.Len() == 0 {
		t.Fatal("empty body")
	}
}

func TestRoute_ReadinessFailsWithoutFirewall(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	srv.handleReadyz(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestRoute_WebDemoBootstrapReflectsDashboardAvailability(t *testing.T) {
	tests := []struct {
		name      string
		runtime   *demoRuntime
		dashboard bool
	}{
		{
			name:      "without durable dashboard",
			runtime:   &demoRuntime{},
			dashboard: false,
		},
		{
			name: "with durable dashboard",
			runtime: &demoRuntime{
				dashHandler: dashboard.NewHandler(nil, nil, dashboard.NewFeed(), nil),
			},
			dashboard: true,
		},
		{
			name: "scripted only with durable dashboard wired",
			runtime: &demoRuntime{
				scriptedOnly: true,
				dashHandler:  dashboard.NewHandler(nil, nil, dashboard.NewFeed(), nil),
			},
			dashboard: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, err := newDemoServer("127.0.0.1:0", tt.runtime)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.lis.Close() })

			want := "globalThis.__AIFW_DEMO_CAPABILITIES__=Object.freeze({dashboard:"
			if tt.dashboard {
				want += "true});\n"
			} else {
				want += "false});\n"
			}
			for _, path := range []string{"/static/workspace-bootstrap.js", "/static/api.js"} {
				res := httptest.NewRecorder()
				srv.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
				if res.Code != http.StatusOK {
					t.Fatalf("%s status=%d body=%s", path, res.Code, res.Body.String())
				}
				if got := res.Body.String(); !strings.HasPrefix(got, want) {
					t.Fatalf("%s prefix=%q, want %q", path, got[:min(len(got), len(want)+20)], want)
				}
			}
		})
	}
}

func TestRoute_Onboarding_ReturnsHTML(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/onboarding", nil)
	srv.handleOnboarding(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type=%q", ct)
	}
}

func TestRoute_App_ReturnsHTML(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/app", nil)
	srv.handleApp(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type=%q", ct)
	}
}

func TestRoute_WorkspaceRedirect_PreservesQuery(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/workspace?lens=ciso&lang=ru&embed=1", nil)
	srv.handleWorkspaceRedirect(w, r)
	if w.Code != http.StatusMovedPermanently {
		t.Fatalf("status=%d, want %d", w.Code, http.StatusMovedPermanently)
	}
	if got, want := w.Header().Get("Location"), "/demo?lens=ciso&lang=ru&embed=1"; got != want {
		t.Fatalf("location=%q, want %q", got, want)
	}
}

func TestRoute_Productivity_ReturnsHTML(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/productivity", nil)
	srv.handleProductivity(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type=%q", ct)
	}
	if w.Body.Len() == 0 {
		t.Fatal("empty body")
	}
}

func TestRoute_CostSavings_ReturnsHTML(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/cost-savings", nil)
	srv.handleCostSavings(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type=%q", ct)
	}
	if w.Body.Len() == 0 {
		t.Fatal("empty body")
	}
}

func TestRoute_ValidateToken_MethodNotAllowed(t *testing.T) {
	srv := newMinimalServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/validate-token", nil)
	srv.handleValidateToken(w, r)
	if w.Code != 405 {
		t.Fatalf("status=%d, want 405", w.Code)
	}
}

func TestRoute_ValidateToken_MissingKey(t *testing.T) {
	srv := newMinimalServer(t)
	body, _ := json.Marshal(map[string]string{"provider": "openai"})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/validate-token", bytes.NewReader(body))
	srv.handleValidateToken(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["valid"] != false {
		t.Fatalf("expected valid=false, got %v", out)
	}
}

func TestRoute_ScriptedOnlyRejectsProviderValidationWithoutNetworkCall(t *testing.T) {
	requests := 0
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer mock.Close()
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")

	srv := newMinimalServer(t)
	srv.rt.scriptedOnly = true
	body, _ := json.Marshal(map[string]string{
		"provider": "custom",
		"key":      "must-not-be-sent",
		"base_url": mock.URL,
	})
	w := httptest.NewRecorder()
	srv.handleValidateToken(w, httptest.NewRequest(http.MethodPost, "/api/validate-token", bytes.NewReader(body)))
	if w.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if requests != 0 {
		t.Fatalf("scripted-only validation made %d network requests", requests)
	}
}

func TestRoute_ValidateToken_UnknownProvider(t *testing.T) {
	srv := newMinimalServer(t)
	body, _ := json.Marshal(map[string]string{"provider": "xyz", "key": "abc"})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/validate-token", bytes.NewReader(body))
	srv.handleValidateToken(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["valid"] != false {
		t.Fatalf("expected valid=false, got %v", out)
	}
	if !strings.Contains(out["error"].(string), "unknown provider") {
		t.Fatalf("error=%v", out["error"])
	}
}

func TestRoute_ValidateToken_OpenAI_Success(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	// Mock OpenAI /v1/models endpoint
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"data":[]}`))
	}))
	defer mock.Close()

	// We can't easily override the URL in handleValidateToken for openai,
	// but we can test the "custom" provider path which allows base_url.
	srv := newMinimalServer(t)
	body, _ := json.Marshal(map[string]string{
		"provider": "custom",
		"key":      "test-key",
		"base_url": mock.URL,
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/validate-token", bytes.NewReader(body))
	srv.handleValidateToken(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["valid"] != true {
		t.Fatalf("expected valid=true, got %v (body=%s)", out, w.Body.String())
	}
}

func TestRoute_ValidateToken_Custom_Failure(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad key", http.StatusUnauthorized)
	}))
	defer mock.Close()

	srv := newMinimalServer(t)
	body, _ := json.Marshal(map[string]string{
		"provider": "custom",
		"key":      "bad-key",
		"base_url": mock.URL,
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/validate-token", bytes.NewReader(body))
	srv.handleValidateToken(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["valid"] != false {
		t.Fatalf("expected valid=false, got %v", out)
	}
}

func TestRoute_ValidateToken_CustomPrivateAddressBlockedByDefault(t *testing.T) {
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "")
	srv := newMinimalServer(t)
	body, _ := json.Marshal(map[string]string{
		"provider": "custom",
		"key":      "must-not-be-forwarded",
		"base_url": "http://127.0.0.1:1/v1",
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/validate-token", bytes.NewReader(body))
	srv.handleValidateToken(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["valid"] != false || out["error"] != "base_url is not allowed" {
		t.Fatalf("unexpected response: %v", out)
	}
}

func TestRoute_UpstreamMode_OpenAI(t *testing.T) {
	srv := newMinimalServer(t)
	body, _ := json.Marshal(upstreamModePost{
		Mode:    "openai",
		APIKey:  "sk-test",
		BaseURL: "http://127.0.0.1:1/v1",
		Model:   "gpt-4o",
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/upstream-mode", bytes.NewReader(body))
	srv.handleUpstreamMode(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var dto upstreamModeDTO
	json.Unmarshal(w.Body.Bytes(), &dto)
	if dto.Mode != "openai" {
		t.Fatalf("mode=%q, want openai", dto.Mode)
	}
	// Verify the openai upstream is wired
	if srv.rt.openaiUp == nil {
		t.Fatal("openaiUp not set")
	}
	if srv.rt.openaiUp.model != "gpt-4o" {
		t.Fatalf("model=%q", srv.rt.openaiUp.model)
	}
	if srv.rt.openaiUp.baseURL != "https://api.openai.com/v1" {
		t.Fatalf("OpenAI mode accepted caller base URL %q", srv.rt.openaiUp.baseURL)
	}
}

func TestRoute_ScriptedOnlyRejectsRemoteUpstreamModes(t *testing.T) {
	for _, mode := range []string{"live", "openai", "custom"} {
		t.Run(mode, func(t *testing.T) {
			srv := newMinimalServer(t)
			srv.rt.scriptedOnly = true
			body, _ := json.Marshal(upstreamModePost{
				Mode: mode, APIKey: "must-not-be-stored", BaseURL: "https://example.com/v1",
			})
			w := httptest.NewRecorder()
			srv.handleUpstreamMode(w, httptest.NewRequest(http.MethodPost, "/api/upstream-mode", bytes.NewReader(body)))
			if w.Code != http.StatusConflict {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if srv.rt.Mode() != modeScripted || srv.rt.openaiUp != nil {
				t.Fatalf("mode=%q upstream=%v", srv.rt.Mode(), srv.rt.openaiUp)
			}
		})
	}
}

func TestRoute_UpstreamMode_OpenAI_DefaultKey(t *testing.T) {
	const testKey = "test-openai-key-from-env"
	t.Setenv("AIFW_DEMO_OPENAI_KEY", testKey)
	srv := newMinimalServer(t)
	body, _ := json.Marshal(upstreamModePost{Mode: "openai"})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/upstream-mode", bytes.NewReader(body))
	srv.handleUpstreamMode(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d, want 200 (default key should be used)", w.Code)
	}
	if srv.rt.openaiUp == nil {
		t.Fatal("openaiUp not set")
	}
	if srv.rt.openaiUp.apiKey != testKey {
		t.Fatalf("apiKey=%q, want %q (from AIFW_DEMO_OPENAI_KEY)", srv.rt.openaiUp.apiKey, testKey)
	}
	if srv.rt.openaiUp.model != "gpt-4o-mini" {
		t.Fatalf("model=%q, want gpt-4o-mini", srv.rt.openaiUp.model)
	}
}

func TestRoute_UpstreamMode_Custom_NoKey(t *testing.T) {
	// Custom mode allows empty API key (unauthenticated endpoints)
	t.Setenv("AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS", "1")
	srv := newMinimalServer(t)
	body, _ := json.Marshal(upstreamModePost{
		Mode:    "custom",
		BaseURL: "http://localhost:11434/v1",
		Model:   "llama3",
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/upstream-mode", bytes.NewReader(body))
	srv.handleUpstreamMode(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var dto upstreamModeDTO
	json.Unmarshal(w.Body.Bytes(), &dto)
	if dto.Mode != "custom" {
		t.Fatalf("mode=%q, want custom", dto.Mode)
	}
}

func TestRoute_UpstreamMode_RejectsInvalidCustomBaseURL(t *testing.T) {
	srv := newMinimalServer(t)
	body, _ := json.Marshal(upstreamModePost{
		Mode: "custom", BaseURL: "file:///etc/passwd", Model: "local",
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/upstream-mode", bytes.NewReader(body))
	srv.handleUpstreamMode(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if srv.rt.Mode() != modeScripted {
		t.Fatalf("invalid custom upstream changed mode to %q", srv.rt.Mode())
	}
}
