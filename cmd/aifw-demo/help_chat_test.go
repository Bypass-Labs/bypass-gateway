package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The onboarding help chat authenticates like every other onboarding API
// (session token, not control-plane auth) and degrades to a 503 the wizard
// can fall back from when the deployment has no LLM configured.
func TestHelpChatEndpointContract(t *testing.T) {
	s, token := newOnboardingAPITestServer(t)

	t.Run("POST without auth is unauthorized", func(t *testing.T) {
		res, _ := callOnboardingHandler(t, s.handleHelpChat, http.MethodPost,
			"/api/demo/help-chat", "", `{"message":"How do I install the client?"}`, "")
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
		}
		if res.Header().Get("WWW-Authenticate") == "" {
			t.Fatal("missing WWW-Authenticate header")
		}
	})

	t.Run("authenticated POST with empty message is rejected", func(t *testing.T) {
		res, payload := callOnboardingHandler(t, s.handleHelpChat, http.MethodPost,
			"/api/demo/help-chat", token, `{"message":"   "}`, "")
		if res.Code != http.StatusBadRequest || payload["error"] == "" {
			t.Fatalf("status=%d payload=%+v", res.Code, payload)
		}
	})

	t.Run("scripted mode without an LLM reports unavailable", func(t *testing.T) {
		res, payload := callOnboardingHandler(t, s.handleHelpChat, http.MethodPost,
			"/api/demo/help-chat", token, `{"message":"How do I install the client?","step":"install","lang":"en"}`, "")
		if res.Code != http.StatusServiceUnavailable || payload["error"] == "" {
			t.Fatalf("status=%d payload=%+v", res.Code, payload)
		}
	})

	t.Run("GET is not allowed", func(t *testing.T) {
		res, _ := callOnboardingHandler(t, s.handleHelpChat, http.MethodGet,
			"/api/demo/help-chat", "", "", "")
		if res.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
		}
	})
}

// callHelpChatFrom issues an authenticated help-chat POST from a specific
// source IP so the per-IP rate boundary can be exercised.
func callHelpChatFrom(t *testing.T, s *demoServer, token, remoteAddr, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/demo/help-chat", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = remoteAddr
	res := httptest.NewRecorder()
	s.handleHelpChat(res, req)
	return res
}

func TestHelpChatRateLimitBoundsOneIP(t *testing.T) {
	s, token := newOnboardingAPITestServer(t)
	const body = `{"message":"How do I install the client?","step":"install","lang":"en"}`
	const floodedIP = "203.0.113.10:44321"
	for i := 1; i <= helpChatRateLimitPerMinute; i++ {
		res := callHelpChatFrom(t, s, token, floodedIP, body)
		if res.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d hit the rate boundary early", i)
		}
	}
	res := callHelpChatFrom(t, s, token, floodedIP, body)
	if res.Code != http.StatusTooManyRequests {
		t.Fatalf("request %d status=%d, want 429", helpChatRateLimitPerMinute+1, res.Code)
	}
	if !strings.Contains(res.Body.String(), "rate limit exceeded") {
		t.Fatalf("429 body=%s", res.Body.String())
	}
}

func TestHelpChatRateLimitIsPerIP(t *testing.T) {
	s, token := newOnboardingAPITestServer(t)
	const body = `{"message":"How do I install the client?","step":"install","lang":"en"}`
	const floodedIP = "203.0.113.20:44322"
	for i := 0; i < helpChatRateLimitPerMinute; i++ {
		callHelpChatFrom(t, s, token, floodedIP, body)
	}
	if res := callHelpChatFrom(t, s, token, floodedIP, body); res.Code != http.StatusTooManyRequests {
		t.Fatalf("flooded IP status=%d, want 429", res.Code)
	}
	// A different source IP keeps its own window: the scripted server has no
	// LLM, so an unaffected request degrades to 503 instead of 429.
	res := callHelpChatFrom(t, s, token, "203.0.113.21:44322", body)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("different IP status=%d body=%s, want 503", res.Code, res.Body.String())
	}
}

func TestHelpChatUnavailableCopyUsesRequestedSupportedLanguage(t *testing.T) {
	for _, tc := range []struct{ lang, marker string }{
		{"en", "not configured"}, {"ru", "не настроен"},
		{"es", "no está configurado"}, {"ar", "غير مُعدّ"},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			s, token := newOnboardingAPITestServer(t)
			body := `{"message":"How do I install the client?","step":"install","lang":"` + tc.lang + `"}`
			res, payload := callOnboardingHandler(t, s.handleHelpChat, http.MethodPost, "/api/demo/help-chat", token, body, "")
			if res.Code != http.StatusServiceUnavailable || !strings.Contains(payload["error"].(string), tc.marker) {
				t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
			}
		})
	}
}
