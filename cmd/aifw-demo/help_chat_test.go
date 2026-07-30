package main

import (
	"net/http"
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
