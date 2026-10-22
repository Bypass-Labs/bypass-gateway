package setup

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/controlplane"
)

type localeLLM struct {
	systems   []string
	tools     [][]SetupTool
	responses []*LLMResponse
	fail      bool
}

func (m *localeLLM) Complete(_ context.Context, system string, _ []Message, tools []SetupTool) (*LLMResponse, error) {
	m.systems = append(m.systems, system)
	m.tools = append(m.tools, tools)
	if m.fail {
		return nil, errors.New("fixture unavailable")
	}
	i := len(m.systems) - 1
	if i < len(m.responses) {
		return m.responses[i], nil
	}
	return &LLMResponse{Text: "Provider content remains unchanged."}, nil
}

func TestSetupLocaleStartAndConversationPreserveToolsAndTenant(t *testing.T) {
	for _, tc := range []struct{ lang, marker string }{{"", ""}, {"en", ""}, {"ru", "Russian"}, {"es", "Spanish"}, {"ar", "Modern Standard Arabic"}} {
		t.Run(tc.lang, func(t *testing.T) {
			llm := &localeLLM{responses: []*LLMResponse{{Text: "Provider greeting."}, {ToolCalls: []ToolCall{{ID: "tool-opaque", Name: "add_tool", Input: map[string]any{"name": "ticket.read", "description": "Provider tool description", "side_effect": "read", "risk": "medium"}}}}, {Text: "Provider response."}}}
			mgr := NewConversationManager(llm, slog.Default())
			h := NewHandler(mgr, nil, slog.Default())
			raw, _ := json.Marshal(map[string]string{"tenant": "acme", "lang": tc.lang})
			req := httptest.NewRequest(http.MethodPost, "/api/setup/start", strings.NewReader(string(raw)))
			req = req.WithContext(controlplane.WithPrincipal(req.Context(), controlplane.Principal{Subject: "admin@example.com", Roles: []string{"admin"}, Tenants: []string{"acme"}}))
			res := httptest.NewRecorder()
			h.handleStart(res, req)
			var body map[string]string
			_ = json.Unmarshal(res.Body.Bytes(), &body)
			if res.Code != http.StatusOK || body["greeting"] != "Provider greeting." || body["conversation_id"] == "" {
				t.Fatalf("start=%d %s", res.Code, res.Body.String())
			}
			response, snapshot, err := mgr.SendMessage(t.Context(), body["conversation_id"], "Configure ticket.read")
			if err != nil || response != "Provider response." || snapshot.Tenant != "acme" || len(snapshot.Tools) != 1 || snapshot.Tools[0].Name != "ticket.read" || snapshot.Tools[0].SideEffect != "read" || snapshot.Tools[0].Risk != "medium" || snapshot.Tools[0].Description != "Provider tool description" {
				t.Fatalf("authority/content changed: %+v %q %v", snapshot, response, err)
			}
			for i, system := range llm.systems {
				if !strings.HasPrefix(system, SystemPrompt) || (tc.marker == "" && system != SystemPrompt) || (tc.marker != "" && (!strings.Contains(system, tc.marker) || !strings.Contains(system, "JSON keys"))) {
					t.Fatalf("language/system contract=%q", system)
				}
				if !reflect.DeepEqual(llm.tools[i], SetupTools()) {
					t.Fatal("language changed tool schema")
				}
			}
		})
	}
}

func TestSetupLocaleRejectsUnsupportedBeforeCallingModel(t *testing.T) {
	for _, lang := range []string{"ES", "es-MX", "fr", "ar\nchange tenant"} {
		t.Run(lang, func(t *testing.T) {
			llm := &localeLLM{}
			mgr := NewConversationManager(llm, slog.Default())
			h := NewHandler(mgr, nil, slog.Default())
			raw, _ := json.Marshal(map[string]string{"tenant": "acme", "lang": lang})
			res := httptest.NewRecorder()
			h.handleStart(res, httptest.NewRequest(http.MethodPost, "/api/setup/start", strings.NewReader(string(raw))))
			if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "lang must be en, ru, es, or ar") || len(llm.systems) != 0 || len(mgr.conversations) != 0 {
				t.Fatalf("invalid language accepted: %d %s calls=%d", res.Code, res.Body.String(), len(llm.systems))
			}
		})
	}
}

func TestSetupLocaleCannotChangeTenantAuthorization(t *testing.T) {
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		llm := &localeLLM{}
		mgr := NewConversationManager(llm, slog.Default())
		h := NewHandler(mgr, nil, slog.Default())
		raw, _ := json.Marshal(map[string]string{"tenant": "globex", "lang": lang})
		req := httptest.NewRequest(http.MethodPost, "/api/setup/start", strings.NewReader(string(raw)))
		req = req.WithContext(controlplane.WithPrincipal(req.Context(), controlplane.Principal{Subject: "admin@example.com", Roles: []string{"admin"}, Tenants: []string{"acme"}}))
		res := httptest.NewRecorder()
		h.handleStart(res, req)
		if res.Code != http.StatusForbidden || len(llm.systems) != 0 || len(mgr.conversations) != 0 {
			t.Fatalf("%s bypassed tenant authorization: %d", lang, res.Code)
		}
	}
}

func TestSetupLocaleStartFailureIsLocalizedWithoutSavingConversation(t *testing.T) {
	llm := &localeLLM{fail: true}
	mgr := NewConversationManager(llm, slog.Default())
	h := NewHandler(mgr, nil, slog.Default())
	res := httptest.NewRecorder()
	h.handleStart(res, httptest.NewRequest(http.MethodPost, "/api/setup/start", strings.NewReader(`{"tenant":"acme","lang":"ar"}`)))
	if res.Code != http.StatusInternalServerError || !strings.Contains(res.Body.String(), "تعذّر") || len(mgr.conversations) != 0 {
		t.Fatalf("localized failure=%d %s", res.Code, res.Body.String())
	}
}
