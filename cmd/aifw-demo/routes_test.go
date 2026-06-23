package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
	// Mock OpenAI /v1/models endpoint
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, "unauthorized", 401)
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
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad key", 401)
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

func TestRoute_UpstreamMode_OpenAI(t *testing.T) {
	srv := newMinimalServer(t)
	body, _ := json.Marshal(upstreamModePost{
		Mode:   "openai",
		APIKey: "sk-test",
		Model:  "gpt-4o",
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
