package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestUsageReportRelevanceSeparatesGenerationFromProviderSupportTraffic(t *testing.T) {
	for _, entry := range []RequestEntry{
		{Provider: "Gemini", Method: http.MethodPost, Path: "/_/BardChatUi/jserror", Action: "blocked", Verdict: "block"},
		{Provider: "Gemini", Method: http.MethodGet, Path: "/generate_204", Action: "direct"},
		{Provider: "ChatGPT", Method: http.MethodPost, Path: "/ces/v1/rgstr", Action: "direct", Verdict: "would_block"},
		{Provider: "Gemini", Method: http.MethodPost, Path: "/_/BardChatUi/data/batchexecute", Action: "direct"},
		{Provider: "Claude", Method: http.MethodPost, Path: "/api/organizations/o/chat_conversations/c/feedback", UserPrompt: "not a prompt"},
	} {
		if usageReportRelevant(entry) {
			t.Errorf("support traffic was reportable: %+v", entry)
		}
	}

	for _, entry := range []RequestEntry{
		{Provider: "Gemini", Method: http.MethodPost, Path: "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"},
		{Provider: "ChatGPT", Method: http.MethodPost, Path: "/backend-api/conversation", UserPrompt: "hello"},
		{Provider: "Claude", Method: "WEBSOCKET", Path: "/socket", UserPrompt: "hello", IsConversation: true},
		{Method: http.MethodGet, Path: "/", Action: "blocked", Verdict: "block"},
		{Provider: "Gemini", Method: http.MethodConnect, Action: "blocked", Verdict: "block"},
	} {
		if !usageReportRelevant(entry) {
			t.Errorf("policy-relevant AI activity was suppressed: %+v", entry)
		}
	}
}

func TestProviderSupportTrafficDoesNotInflateFlaggedCount(t *testing.T) {
	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.recordCompletedDashboardActivity(RequestEntry{
		Provider: "Gemini", Method: http.MethodPost, Path: "/_/BardChatUi/jserror",
		Action: "blocked", Verdict: "block", Detection: "engineering", MatchedRules: []string{"engineering"},
	})
	proxy.recordCompletedDashboardActivity(RequestEntry{
		Provider: "Gemini", Method: http.MethodPost,
		Path:   "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
		Action: "blocked", Verdict: "block", Detection: "engineering", MatchedRules: []string{"engineering"},
	})

	snapshot := proxy.stats.Snapshot()
	if snapshot.Recorded != 2 || snapshot.AIRequests != 1 || snapshot.Flagged != 1 {
		t.Fatalf("filtered local counters = %+v", snapshot)
	}
}

func TestNativeDashboardUsesFilteredFlaggedCounter(t *testing.T) {
	html := string(dashboardHTML)
	if !strings.Contains(html, "typeof s.stats.flagged_requests === 'number' ? s.stats.flagged_requests : s.stats.blocked") {
		t.Fatal("native dashboard does not prefer the policy-relevant flagged counter")
	}
}

func TestReportUsageUploadsOneGenerationAndSuppressesSupportRequests(t *testing.T) {
	received := make(chan map[string]any, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode usage: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- payload
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	proxy := NewProxy(&Config{
		Mode: "org", TenantURL: server.URL, AppID: "app-id", DeviceID: "device-123",
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "client-config.json"),
	}, nil)
	for _, path := range []string{"/_/BardChatUi/jserror", "/generate_204", "/ces/v1/rgstr", "/_/BardChatUi/data/batchexecute"} {
		proxy.reportUsageAsync(RequestEntry{
			RequestID: uuid.NewString(), Provider: "Gemini", Method: http.MethodPost, Path: path,
			Action: "blocked", Verdict: "block", StatusCode: http.StatusForbidden,
		})
	}
	proxy.reportUsageAsync(RequestEntry{
		RequestID: uuid.NewString(), Provider: "Gemini", Host: "gemini.google.com", Method: http.MethodPost,
		Path:   "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
		Action: "direct", StatusCode: http.StatusOK, UserPrompt: "one prompt", AIResponse: "one response",
	})

	select {
	case payload := <-received:
		if payload["path"] != "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate" ||
			payload["user_prompt"] != "one prompt" {
			t.Fatalf("uploaded payload = %+v", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("generation usage was not uploaded")
	}
	select {
	case payload := <-received:
		t.Fatalf("support request was uploaded: %+v", payload)
	case <-time.After(100 * time.Millisecond):
	}
}
