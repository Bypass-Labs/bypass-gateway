package setup

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/controlplane"
)

func setupHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	mock := &mockLLM{textResponse: "Hello! Let's configure your firewall."}
	mgr := NewConversationManager(mock, slog.Default())

	convID, _, err := mgr.Start(context.Background(), "acme")
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	applyFn := func(_ context.Context, _, _, _ []byte) error { return nil }
	h := NewHandler(mgr, applyFn, slog.Default())
	return h, convID
}

func TestHandler_Start(t *testing.T) {
	mock := &mockLLM{textResponse: "Hello! Let's get started."}
	mgr := NewConversationManager(mock, slog.Default())
	h := NewHandler(mgr, nil, slog.Default())

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	body := `{"tenant":"acme"}`
	req := httptest.NewRequest("POST", "/api/setup/start", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["conversation_id"] == "" {
		t.Fatal("expected non-empty conversation_id")
	}
	if resp["greeting"] == "" {
		t.Fatal("expected non-empty greeting")
	}
}

func TestHandler_Start_MissingTenant(t *testing.T) {
	mock := &mockLLM{textResponse: "Hi"}
	mgr := NewConversationManager(mock, slog.Default())
	h := NewHandler(mgr, nil, slog.Default())

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	body := `{}`
	req := httptest.NewRequest("POST", "/api/setup/start", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestHandler_RejectsCrossTenantConversationAccess(t *testing.T) {
	h, convID := setupHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	principal := controlplane.Principal{Subject: "operator", Roles: []string{"setup"}, Tenants: []string{"other"}}
	tests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/setup/start", `{"tenant":"acme"}`},
		{http.MethodPost, "/api/setup/message", `{"conversation_id":"` + convID + `","message":"change policy"}`},
		{http.MethodGet, "/api/setup/config/" + convID, ""},
		{http.MethodPost, "/api/setup/validate/" + convID, ""},
		{http.MethodPost, "/api/setup/export/" + convID, ""},
		{http.MethodPost, "/api/setup/apply/" + convID, ""},
	}
	for _, tc := range tests {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req = req.WithContext(controlplane.WithPrincipal(req.Context(), principal))
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestHandler_Message(t *testing.T) {
	h, convID := setupHandler(t)

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	body := `{"conversation_id":"` + convID + `","message":"We have 15 agents"}`
	req := httptest.NewRequest("POST", "/api/setup/message", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["response"] == "" {
		t.Fatal("expected non-empty response")
	}
	if resp["config"] == nil {
		t.Fatal("expected config in response")
	}
}

func TestHandler_Config(t *testing.T) {
	h, convID := setupHandler(t)

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/api/setup/config/"+convID, nil)
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var snap BuilderSnapshot
	if err := json.NewDecoder(w.Body).Decode(&snap); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if snap.Tenant != "acme" {
		t.Fatalf("expected tenant acme, got %s", snap.Tenant)
	}
}

func TestHandler_Config_NotFound(t *testing.T) {
	h, _ := setupHandler(t)

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("GET", "/api/setup/config/bad-id", nil)
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestHandler_Validate(t *testing.T) {
	h, convID := setupHandler(t)

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("POST", "/api/setup/validate/"+convID, nil)
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Empty builder should have validation errors.
	if resp["valid"] != false {
		t.Fatal("expected valid=false for empty config")
	}
}

func TestHandler_Export(t *testing.T) {
	h, convID := setupHandler(t)

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("POST", "/api/setup/export/"+convID, nil)
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp["catalog_yaml"] == "" {
		t.Fatal("expected non-empty catalog_yaml")
	}
	if resp["roles_yaml"] == "" {
		t.Fatal("expected non-empty roles_yaml")
	}
	if resp["tenant_yaml"] == "" {
		t.Fatal("expected non-empty tenant_yaml")
	}
}

func TestHandler_Apply(t *testing.T) {
	h, convID := setupHandler(t)

	// apply now validates first, so give the conversation a minimal VALID config.
	b, err := h.mgr.GetBuilder(convID)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetIdentity(IdentityDef{Method: "jwt"}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddTool(ToolDef{Name: "t1", SideEffect: "read", Risk: "low"}); err != nil {
		t.Fatal(err)
	}
	if err := b.AddRole(RoleDef{Name: "r1", ToolsAllow: []string{"t1"}}); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("POST", "/api/setup/apply/"+convID, nil)
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]bool
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !resp["applied"] {
		t.Fatal("expected applied=true")
	}
}

func TestHandler_Apply_NotSupported(t *testing.T) {
	mock := &mockLLM{textResponse: "Hi"}
	mgr := NewConversationManager(mock, slog.Default())
	h := NewHandler(mgr, nil, slog.Default()) // nil applyFn

	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("POST", "/api/setup/apply/some-id", nil)
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501, got %d", w.Code)
	}
}

// TestHandler_Apply_IncompleteConfigReturns400 verifies an incomplete config
// (no roles/tools/identity) returns an actionable 400 with validation errors,
// not a generic 500.
func TestHandler_Apply_IncompleteConfigReturns400(t *testing.T) {
	h, convID := setupHandler(t) // fresh conversation: empty builder
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest("POST", "/api/setup/apply/"+convID, nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for incomplete config, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "validation_errors") {
		t.Fatalf("expected validation_errors in body, got %s", w.Body.String())
	}
}
