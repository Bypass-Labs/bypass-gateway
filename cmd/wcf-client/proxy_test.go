package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/andybalholm/brotli"
)

func TestDashboardActivityExcludesSuccessfulNonAIProxyTraffic(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	forward := func(host string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, upstream.URL+"/status", nil)
		request.Host = host
		response := httptest.NewRecorder()
		proxy.handleHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", host, response.Code)
		}
	}

	forward("updates.example")
	if entries := proxy.RecentRequests(10); len(entries) != 0 {
		t.Fatalf("successful non-AI request leaked into dashboard activity: %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.AIRequests != 0 || snapshot.Direct != 1 {
		t.Fatalf("non-AI request counters = %+v", snapshot)
	}
	if count := timelineRequestCount(proxy); count != 0 {
		t.Fatalf("non-AI request changed AI timeline count to %d", count)
	}

	forward("claude.ai")
	entries := proxy.RecentRequests(10)
	if len(entries) != 1 || entries[0].Provider != "Claude" || entries[0].Host != "claude.ai" {
		t.Fatalf("recognized AI request missing from dashboard activity: %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.AIRequests != 1 || snapshot.Direct != 2 {
		t.Fatalf("AI request counters = %+v", snapshot)
	}
	if count := timelineRequestCount(proxy); count != 1 {
		t.Fatalf("AI timeline count = %d, want 1", count)
	}

	blockedRequest := httptest.NewRequest(http.MethodGet, "http://unlisted.example/", nil)
	blockedResponse := httptest.NewRecorder()
	proxy.blockDestinationPolicy(blockedResponse, blockedRequest, "unlisted.example", "", &BlockVerdict{
		Blocked: true, Rule: "application-policy", Reason: "Application is not allowlisted",
		Type: "application_policy", Label: "unlisted-application",
	})
	entries = proxy.RecentRequests(10)
	if len(entries) != 2 || entries[0].Host != "unlisted.example" || entries[0].Action != "blocked" || entries[0].Provider != "" {
		t.Fatalf("unknown policy block was not retained as evidence: %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.AIRequests != 1 {
		t.Fatalf("unknown policy block changed AI request count: %+v", snapshot)
	}
	if count := timelineRequestCount(proxy); count != 2 {
		t.Fatalf("recorded activity timeline count = %d, want 2", count)
	}
}

func TestClassifyShadowAIRequestRequiresStructuredGenerationEvidence(t *testing.T) {
	shadow := RequestEntry{
		Host: "noor-internal-ai.pages.dev", Method: http.MethodPost, Path: "/api/chat",
		RequestBody: `{"messages":[{"role":"user","content":"What is the capital of Japan?"}]}`,
	}
	classifyShadowAIRequest(&shadow)
	if !shadow.ShadowAI || shadow.Provider != shadowAIUsageProvider ||
		shadow.ShadowAIReason != shadowAIUnregisteredReason || shadow.UserPrompt == "" ||
		captureProtocolForUsage(shadow) != "generic_web_chat" {
		t.Fatalf("Noor-style request classification = %+v", shadow)
	}

	for name, entry := range map[string]RequestEntry{
		"known provider": {
			Provider: "OpenAI", Host: "api.openai.com", Method: http.MethodPost, Path: "/v1/chat/completions",
			RequestBody: `{"messages":[{"role":"user","content":"hello"}]}`,
		},
		"registered custom app": {
			ApplicationID: "internal-copilot", Host: "ai.example.test", Method: http.MethodPost, Path: "/api/chat",
			RequestBody: `{"messages":[{"role":"user","content":"hello"}]}`,
		},
		"ordinary json mutation": {
			Host: "crm.example.test", Method: http.MethodPost, Path: "/api/analytics",
			RequestBody: `{"messages":[{"role":"user","content":"button opened"}]}`,
		},
		"page visit": {Host: "noor-internal-ai.pages.dev", Method: http.MethodGet, Path: "/"},
	} {
		t.Run(name, func(t *testing.T) {
			classifyShadowAIRequest(&entry)
			if entry.ShadowAI || entry.Provider == shadowAIUsageProvider {
				t.Fatalf("false positive classification = %+v", entry)
			}
		})
	}
}

func TestMonitorCoverageRetainsUnknownWebTrafficWithoutPromotingAIActivity(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.ApplicationPolicy.Mode = applicationpolicy.ModeMonitor
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	enforcer := NewPolicyEnforcer(nil)
	enforcer.applyPolicyBundle(validated)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(enforcer)
	if !proxy.RequiresFullApplicationCoverage() || !proxy.isAIHost("news.example") {
		t.Fatal("monitor policy did not place the unknown destination in application-policy scope")
	}

	request := httptest.NewRequest(http.MethodPost, upstream.URL+"/submit", strings.NewReader(`{"prompt":"ordinary website form"}`))
	request.Host = "news.example"
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
	entries := proxy.RecentRequests(10)
	if len(entries) != 1 || entries[0].Host != "news.example" ||
		entries[0].Provider != "" || entries[0].ApplicationDisposition != "monitor" {
		t.Fatalf("administrator-scoped monitor traffic was not retained: %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.AIRequests != 0 || snapshot.Recorded != 1 {
		t.Fatalf("unknown monitor-scope counters = %+v", snapshot)
	}
	if count := timelineRequestCount(proxy); count != 1 {
		t.Fatalf("unknown monitor-scope activity timeline count = %d, want 1", count)
	}
}

func TestSignedTrafficModesCaptureOrdinaryWebLocallyWithoutAIUsage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ordinary web page"))
	}))
	defer upstream.Close()
	for _, mode := range []string{"ai_only", "all", "all_plus_exclusions"} {
		t.Run(mode, func(t *testing.T) {
			bundle := validDesktopPolicyBundle()
			bundle.TrafficModes = map[string]string{clientTrafficOS(): mode}
			bundle.TrafficExclusions = map[string][]clientTrafficExclusion{
				clientTrafficOS(): {{Type: "host", Value: "excluded-ai.test"}},
			}
			resealDesktopPolicyBundle(&bundle)
			validated, err := validateClientPolicyBundle(bundle)
			if err != nil {
				t.Fatal(err)
			}
			enforcer := NewPolicyEnforcer(nil)
			enforcer.applyPolicyBundle(validated)
			proxy := NewProxy(&Config{Mode: "org", path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
			proxy.SetEnforcer(enforcer)
			request := httptest.NewRequest(http.MethodGet, upstream.URL+"/route-probe", nil)
			request.Host = "unlisted-ai.test"
			response := httptest.NewRecorder()
			proxy.handleHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("route status = %d", response.Code)
			}
			want := 1
			if mode == "ai_only" {
				want = 0
			}
			entries := proxy.RecentRequests(10)
			if len(entries) != want || proxy.stats.Snapshot().AIRequests != 0 {
				t.Fatalf("local capture = %+v, counters = %+v", entries, proxy.stats.Snapshot())
			}
			for _, entry := range entries {
				if entry.Host != "unlisted-ai.test" || entry.Path != "/route-probe" ||
					entry.Provider != "" || entry.ShadowAI || usageReportRelevant(entry) {
					t.Fatalf("ordinary local capture was promoted to AI usage: %+v", entry)
				}
			}
		})
	}
}

func TestGuestCapturesAllTrafficLocallyWithoutPromotingAIUsage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"captured":true}`))
	}))
	defer upstream.Close()

	cfg := &Config{Mode: "guest", path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	if proxy.trafficMode() != "all" || proxy.systemProxyPolicy().TrafficMode != "all" ||
		!proxy.RequiresFullInterceptionScope() || !proxy.isAIHost("news.example") {
		t.Fatal("guest mode did not select full local capture")
	}

	request := httptest.NewRequest(
		http.MethodPost, upstream.URL+"/submit",
		strings.NewReader(`{"message":"guest traffic"}`),
	)
	request.Host = "news.example"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
	entries := proxy.RecentRequests(10)
	if len(entries) != 1 || entries[0].Host != "news.example" || entries[0].Provider != "" ||
		!strings.Contains(entries[0].RequestBody, "guest traffic") ||
		!strings.Contains(entries[0].ResponseBody, `"captured":true`) {
		t.Fatalf("guest all-traffic capture = %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.Recorded != 1 || snapshot.AIRequests != 0 {
		t.Fatalf("guest capture counters = %+v", snapshot)
	}
}

func TestConnectHTTPInspectionCompatibility(t *testing.T) {
	tests := []struct {
		name      string
		authority string
		host      string
		provider  string
		want      bool
	}{
		{name: "ordinary HTTPS", authority: "example.com:443", host: "example.com", want: true},
		{name: "implicit HTTPS port", authority: "example.com", host: "example.com", want: true},
		{name: "ordinary non-HTTP TLS port", authority: "example.com:5228", host: "example.com", want: false},
		{name: "Google messaging protocol", authority: "mtalk.google.com:443", host: "mtalk.google.com", want: false},
		{name: "Apple pinned location service", authority: "gsp57-ssl-background.ls.apple.com:443", host: "gsp57-ssl-background.ls.apple.com", want: false},
		{name: "recognized AI custom port", authority: "api.anthropic.com:8443", host: "api.anthropic.com", provider: "Anthropic", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := connectSupportsHTTPInspection(test.authority, test.host, test.provider); got != test.want {
				t.Fatalf("connectSupportsHTTPInspection(%q, %q, %q) = %t, want %t",
					test.authority, test.host, test.provider, got, test.want)
			}
		})
	}
}

func TestInfrastructureHostIsNotPromotedByProviderName(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	proxy := NewProxy(&Config{
		path:      filepath.Join(t.TempDir(), "client-config.json"),
		TenantURL: "https://claude.ai",
	}, nil)
	if proxy.providerForHost("claude.ai") != "Claude" || proxy.isAIHost("claude.ai") {
		t.Fatal("test precondition failed: tenant infrastructure host must be outside AI routing scope")
	}

	request := httptest.NewRequest(http.MethodGet, upstream.URL+"/health", nil)
	request.Host = "claude.ai"
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", response.Code)
	}
	if entries := proxy.RecentRequests(10); len(entries) != 0 {
		t.Fatalf("infrastructure request leaked into AI activity: %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.AIRequests != 0 {
		t.Fatalf("infrastructure request changed AI count: %+v", snapshot)
	}
}

func TestOrgAIConnectFailsClosedWithoutInspectionCA(t *testing.T) {
	cfg := &Config{Mode: "org"}
	proxy := NewProxy(cfg, nil)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodConnect, "http://api.openai.com:443", nil)
	request.Host = "api.openai.com:443"

	proxy.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d body=%s", recorder.Code, http.StatusServiceUnavailable, recorder.Body.String())
	}
	if recorder.Header().Get("X-WCF-Blocked") != "true" {
		t.Fatal("missing fail-closed response header")
	}
	var body map[string]string
	if err := json.NewDecoder(recorder.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["type"] != "policy_unavailable" || body["rule"] != "tls-inspection-unavailable" {
		t.Fatalf("unexpected block response: %+v", body)
	}
	if got := proxy.stats.Snapshot().Blocked; got != 1 {
		t.Fatalf("blocked count = %d, want 1", got)
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 || entries[0].Action != "blocked" || entries[0].StatusCode != http.StatusServiceUnavailable || entries[0].Verdict != "block" {
		t.Fatalf("missing fail-closed audit entry: %+v", entries)
	}
}

func TestProviderTrackerIncludesPolicyDefinedAliases(t *testing.T) {
	var tracker ProviderTracker
	tracker.Track("platform.claude.com", "Claude", false)
	tracker.Track("claude.ai", "claude", true)

	got := tracker.Breakdown()
	if len(got) != 1 || got[0].Host != "platform.claude.com" || got[0].Name != "Claude" || got[0].Requests != 2 || got[0].Errors != 1 {
		t.Fatalf("dynamic provider breakdown = %+v", got)
	}
}

func TestReassembleSSE_OpenAI(t *testing.T) {
	// Realistic OpenAI chat completion streaming response.
	sse := strings.Join([]string{
		`data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","model":"gpt-4","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}`,
		"",
		`data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","model":"gpt-4","choices":[{"index":0,"delta":{"content":"Hello"},"finish_reason":null}]}`,
		"",
		`data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","model":"gpt-4","choices":[{"index":0,"delta":{"content":" world"},"finish_reason":null}]}`,
		"",
		`data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","model":"gpt-4","choices":[{"index":0,"delta":{"content":"!"},"finish_reason":null}]}`,
		"",
		`data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","model":"gpt-4","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		"",
		"data: [DONE]",
		"",
	}, "\n")

	got := reassembleSSE([]byte(sse))
	want := "Hello world!"
	if got != want {
		t.Errorf("reassembleSSE(OpenAI) = %q, want %q", got, want)
	}
}

func TestReassembleSSE_Anthropic(t *testing.T) {
	// Realistic Anthropic Messages API streaming response.
	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_abc","type":"message","role":"assistant","content":[],"model":"claude-sonnet-4-20250514","stop_reason":null}}`,
		"",
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		"",
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"The"}}`,
		"",
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" answer"}}`,
		"",
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":" is 42."}}`,
		"",
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		"",
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":8}}`,
		"",
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
		"",
	}, "\n")

	got := reassembleSSE([]byte(sse))
	want := "The answer is 42."
	if got != want {
		t.Errorf("reassembleSSE(Anthropic) = %q, want %q", got, want)
	}
}

func TestExtractTokenUsage_AnthropicStreamingMergesStartAndDelta(t *testing.T) {
	sse := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":70,"output_tokens":0}}}`,
		``,
		`event: message_delta`,
		`data:{"type":"message_delta","usage":{"output_tokens":20}}`,
		``,
	}, "\n")

	input, output, total := extractTokenUsage([]byte(sse))
	if input != 70 || output != 20 || total != 90 {
		t.Fatalf("Anthropic streaming usage = (%d, %d, %d), want (70, 20, 90)", input, output, total)
	}
}

func TestExtractUserPrompt_TopLevelPrompt(t *testing.T) {
	got := extractUserPrompt([]byte(`{"prompt":"hello from Claude web"}`))
	if got != "hello from Claude web" {
		t.Fatalf("top-level prompt = %q", got)
	}
}

func TestExtractUserPrompt_OpenAIResponsesAndCohere(t *testing.T) {
	responses := []byte(`{"input":[{"role":"developer","content":"hidden instruction"},{"role":"user","content":[{"type":"input_text","text":"customer Responses prompt"}]}]}`)
	if got := extractUserPrompt(responses); got != "customer Responses prompt" {
		t.Fatalf("Responses prompt = %q", got)
	}
	if got := extractUserPrompt([]byte(`{"message":"customer Cohere prompt"}`)); got != "customer Cohere prompt" {
		t.Fatalf("Cohere prompt = %q", got)
	}
}

func TestExtractAIResponse_OpenAIContentArraysAndCohere(t *testing.T) {
	chat := []byte(`{"choices":[{"message":{"content":[{"type":"text","text":"array "},{"type":"output_text","text":"reply"}]}}]}`)
	if got := extractAIResponse(chat); got != "array reply" {
		t.Fatalf("Chat Completions content array = %q", got)
	}
	cohereV1 := []byte(`{"text":"Cohere v1 reply"}`)
	if got := extractAIResponse(cohereV1); got != "Cohere v1 reply" {
		t.Fatalf("Cohere v1 response = %q", got)
	}
	cohereV2 := []byte(`{"message":{"role":"assistant","content":[{"type":"text","text":"Cohere v2 reply"}]}}`)
	if got := extractAIResponse(cohereV2); got != "Cohere v2 reply" {
		t.Fatalf("Cohere v2 response = %q", got)
	}
}

func TestGeminiInteractionsCapture(t *testing.T) {
	body := []byte(`{"model":"gemini-3.6-flash","input":"Gemini interaction prompt"}`)
	if got := extractUserPrompt(body); got != "Gemini interaction prompt" {
		t.Fatalf("Gemini interaction prompt = %q", got)
	}
	response := []byte(`{"steps":[{"type":"user_input","content":[{"type":"text","text":"copy"}]},{"type":"model_output","content":[{"type":"text","text":"Gemini interaction reply"}]}],"usage":{"total_input_tokens":16,"total_output_tokens":6,"total_tokens":22}}`)
	if got := extractAIResponse(response); got != "Gemini interaction reply" {
		t.Fatalf("Gemini interaction response = %q", got)
	}
	input, output, total := extractTokenUsage(response)
	if input != 16 || output != 6 || total != 22 {
		t.Fatalf("Gemini interaction usage = (%d, %d, %d)", input, output, total)
	}
	stream := []byte(`data: {"event_type":"interaction.completed","interaction":` + string(response) + `}` + "\n")
	if got := reassembleSSE(stream); got != "Gemini interaction reply" {
		t.Fatalf("Gemini interaction SSE = %q", got)
	}
	input, output, total = extractTokenUsage(stream)
	if input != 16 || output != 6 || total != 22 {
		t.Fatalf("Gemini interaction SSE usage = (%d, %d, %d)", input, output, total)
	}
}

func TestReassembleSSE_OpenAIResponsesAndCohere(t *testing.T) {
	responses := strings.Join([]string{
		`data:{"type":"response.output_text.delta","delta":"Responses "}`,
		`data: {"type":"response.output_text.delta","delta":"stream"}`,
		`data: {"type":"response.completed","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"Responses final"}]}]}}`,
		`data: [DONE]`,
	}, "\r\n")
	if got := reassembleSSE([]byte(responses)); got != "Responses final" {
		t.Fatalf("Responses SSE = %q", got)
	}

	cohere := strings.Join([]string{
		`data: {"type":"content-delta","delta":{"message":{"content":{"text":"Cohere "}}}}`,
		`data:{"type":"content-delta","delta":{"message":{"content":{"text":"stream"}}}}`,
	}, "\n")
	if got := reassembleSSE([]byte(cohere)); got != "Cohere stream" {
		t.Fatalf("Cohere SSE = %q", got)
	}
}

func TestExtractTokenUsage_OpenAIResponsesEventAndCohere(t *testing.T) {
	responses := []byte(`data: {"type":"response.completed","response":{"usage":{"input_tokens":21,"output_tokens":8}}}` + "\n")
	input, output, total := extractTokenUsage(responses)
	if input != 21 || output != 8 || total != 29 {
		t.Fatalf("Responses usage = (%d, %d, %d)", input, output, total)
	}
	input, output, total = extractTokenUsage([]byte(`{"usage":{"billed_units":{"input_tokens":9,"output_tokens":4}}}`))
	if input != 9 || output != 4 || total != 13 {
		t.Fatalf("Cohere usage = (%d, %d, %d)", input, output, total)
	}
}

func TestConversationPathRecognizesGenerationWithoutMutations(t *testing.T) {
	for _, path := range []string{
		"/api/organizations/o/chat_conversations/c/completion",
		"/v1/responses",
		"/v1/messages",
		"/backend-api/conversation",
		"/v1/models/gemini:streamGenerateContent",
		"/v1/sonar",
		"/v1beta/interactions",
	} {
		if !isConversationPath(path) {
			t.Errorf("generation path %q was not recognized", path)
		}
	}
	for _, path := range []string{
		"/api/organizations/o/chat_conversations/c/feedback",
		"/api/organizations/o/chat_conversations/c/rename",
		"/api/organizations/o/chat_conversations/c/archive",
		"/v1/messages/count_tokens",
		"/v1/messages/batches",
	} {
		if isConversationPath(path) {
			t.Errorf("non-generation path %q was recognized as a conversation", path)
		}
	}
}

func TestCaptureProtocolForPath(t *testing.T) {
	tests := map[string]string{
		"/gateway/openai/v1/chat/completions":                  "openai_chat_completions",
		"/v1/responses":                                        "openai_responses",
		"/anthropic/v1/messages":                               "anthropic_messages",
		"/v1/sonar":                                            "perplexity_sonar",
		"/v1beta2/interactions":                                "gemini_interactions",
		"/v1beta/models/gemini:streamGenerateContent":          "gemini_generate_content",
		"/api/organizations/o/chat_conversations/c/completion": "claude_web",
		"/v1/messages/count_tokens":                            "",
	}
	for path, want := range tests {
		if got := captureProtocolForPath(path); got != want {
			t.Errorf("captureProtocolForPath(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestReassembleSSE_Empty(t *testing.T) {
	got := reassembleSSE([]byte(""))
	if got != "" {
		t.Errorf("reassembleSSE(empty) = %q, want empty", got)
	}

	got = reassembleSSE([]byte("data: [DONE]\n"))
	if got != "" {
		t.Errorf("reassembleSSE([DONE] only) = %q, want empty", got)
	}
}

func TestReassembleSSE_NonSSELines(t *testing.T) {
	// Lines without "data: " prefix should be ignored.
	sse := strings.Join([]string{
		": comment line",
		"event: some_event",
		`data: {"choices":[{"delta":{"content":"ok"}}]}`,
		"",
		"retry: 5000",
		"id: 123",
		"data: [DONE]",
	}, "\n")

	got := reassembleSSE([]byte(sse))
	if got != "ok" {
		t.Errorf("reassembleSSE(mixed lines) = %q, want %q", got, "ok")
	}
}

func TestReassembleSSE_MalformedJSON(t *testing.T) {
	// Malformed JSON payloads should be skipped, not crash.
	sse := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"before"}}]}`,
		"",
		`data: {invalid json`,
		"",
		`data: {"choices":[{"delta":{"content":" after"}}]}`,
		"",
		"data: [DONE]",
	}, "\n")

	got := reassembleSSE([]byte(sse))
	if got != "before after" {
		t.Errorf("reassembleSSE(malformed) = %q, want %q", got, "before after")
	}
}

func TestExtractModel(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"openai", `{"model":"gpt-4","messages":[]}`, "gpt-4"},
		{"anthropic", `{"model":"claude-sonnet-4-20250514","max_tokens":1024}`, "claude-sonnet-4-20250514"},
		{"no model", `{"messages":[]}`, ""},
		{"invalid json", `not json`, ""},
		{"empty", ``, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractModel([]byte(tt.body))
			if got != tt.want {
				t.Errorf("extractModel() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTruncateStr(t *testing.T) {
	if got := truncateStr("hello", 10); got != "hello" {
		t.Errorf("truncateStr short = %q", got)
	}
	if got := truncateStr("hello world", 5); got != "hello" {
		t.Errorf("truncateStr long = %q", got)
	}
	if got := truncateStr("", 5); got != "" {
		t.Errorf("truncateStr empty = %q", got)
	}
}

func TestDecompressBody(t *testing.T) {
	// Identity (no encoding).
	data := []byte("hello")
	if got := decompressBody(data, ""); string(got) != "hello" {
		t.Errorf("decompressBody identity = %q", got)
	}
	var encoded bytes.Buffer
	writer := brotli.NewWriter(&encoded)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if got, complete := decompressBodyForCapture(encoded.Bytes(), "br"); !complete || string(got) != "hello" {
		t.Fatalf("decompressBody Brotli = %q complete=%t", got, complete)
	}
	// Unknown encoding returns raw.
	if got := decompressBody(data, "snappy"); string(got) != "hello" {
		t.Errorf("decompressBody unknown = %q", got)
	}
	if got := capturedResponseBodyString([]byte{0xff, 0x00}, "application/octet-stream", "", true); !strings.Contains(got, "Binary body") {
		t.Errorf("binary response preview = %q", got)
	}
}

// TestTrafficModeControlsInterceptionScope proves the admin-selected traffic
// routing mode actually changes what the client intercepts: ai_only limits the
// proxy to AI hosts, while "all" pulls every web destination into scope (and the
// PAC follows), so picking "All traffic" really does route non-AI hosts through
// the gateway. Infrastructure hosts stay excluded regardless.
func TestTrafficModeControlsInterceptionScope(t *testing.T) {
	buildProxy := func(mode string, exclusions ...clientTrafficExclusion) *Proxy {
		bundle := validDesktopPolicyBundle()
		bundle.ApplicationPolicy.Mode = applicationpolicy.ModeDenylist
		if mode != "" {
			bundle.TrafficModes = map[string]string{clientTrafficOS(): mode}
		}
		if len(exclusions) > 0 {
			bundle.TrafficExclusions = map[string][]clientTrafficExclusion{clientTrafficOS(): exclusions}
		}
		resealDesktopPolicyBundle(&bundle)
		validated, err := validateClientPolicyBundle(bundle)
		if err != nil {
			t.Fatalf("validate bundle: %v", err)
		}
		enforcer := NewPolicyEnforcer(nil)
		enforcer.applyPolicyBundle(validated)
		proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
		proxy.SetEnforcer(enforcer)
		return proxy
	}

	// Default (ai_only): a non-AI host is out of scope; the PAC does not force
	// full coverage. A known AI host stays in scope.
	aiOnly := buildProxy("")
	if m := aiOnly.trafficMode(); m != "ai_only" {
		t.Fatalf("default traffic mode = %q, want ai_only", m)
	}
	if aiOnly.isAIHost("news.example") {
		t.Fatal("ai_only mode intercepted a non-AI host")
	}
	if aiOnly.RequiresFullInterceptionScope() {
		t.Fatal("ai_only mode requested full interception scope (PAC would route everything)")
	}
	if !aiOnly.isAIHost("tenant.example.ai") {
		t.Fatal("ai_only mode dropped a known policy host")
	}

	// "all": every web destination is in scope and the PAC routes everything;
	// infrastructure is still excluded.
	all := buildProxy("all")
	if all.trafficMode() != "all" {
		t.Fatalf("traffic mode = %q, want all", all.trafficMode())
	}
	if !all.isAIHost("news.example") {
		t.Fatal("all mode did not intercept a non-AI host")
	}
	if !all.RequiresFullInterceptionScope() {
		t.Fatal("all mode did not request full interception scope for the PAC")
	}
	for _, infra := range all.InfrastructureDomains() {
		if all.isAIHost(infra) {
			t.Fatalf("all mode intercepted an infrastructure host %q", infra)
		}
	}

	// "all_plus_exclusions" keeps general traffic in scope while a signed host
	// exclusion (and its subdomains) bypasses both PAC and proxy interception.
	excl := buildProxy("all_plus_exclusions", clientTrafficExclusion{Type: "host", Value: "excluded-ai.test"})
	if !excl.isAIHost("news.example") || !excl.RequiresFullInterceptionScope() {
		t.Fatal("all_plus_exclusions mode did not route general traffic")
	}
	if excl.isAIHost("excluded-ai.test") || excl.isAIHost("child.excluded-ai.test") {
		t.Fatal("all_plus_exclusions intercepted a signed host exclusion")
	}
	pac := pacScriptForRoutingPolicy(
		"localhost:8400", excl.PolicyDomains(), excl.InfrastructureDomains(),
		excl.trafficExclusions(), excl.RequiresFullInterceptionScope(),
	)
	exclusion := `host == "excluded-ai.test"`
	fullCoverage := `url.substring(0, 5) == "http:"`
	if !strings.Contains(pac, exclusion) || strings.Index(pac, exclusion) > strings.Index(pac, fullCoverage) {
		t.Fatalf("signed exclusion is absent or follows full coverage in PAC:\n%s", pac)
	}

	// Stored exclusions are inert in "all" mode.
	allWithInactiveExclusion := buildProxy("all", clientTrafficExclusion{Type: "host", Value: "excluded-ai.test"})
	if !allWithInactiveExclusion.isAIHost("excluded-ai.test") || len(allWithInactiveExclusion.trafficExclusions()) != 0 {
		t.Fatal("all mode incorrectly applied an all_plus_exclusions carve-out")
	}
}

func TestPACScriptSupportsEverySignedTrafficExclusionType(t *testing.T) {
	pac := pacScriptForRoutingPolicy(
		"localhost:8400",
		[]string{"claude.ai"},
		[]string{"localhost"},
		[]clientTrafficExclusion{
			{Type: "host", Value: "excluded-ai.test"},
			{Type: "path", Value: "/private"},
			{Type: "contains", Value: "tenant=internal"},
			{Type: "regex", Value: `^https://[^/]+/regulated/`},
		},
		true,
	)
	for _, clause := range []string{
		`host == "excluded-ai.test"`,
		`path.indexOf("/private") >= 0`,
		`url.indexOf("tenant=internal") >= 0`,
		`wcfRegexMatch("^https://[^/]+/regulated/", url)`,
	} {
		if !strings.Contains(pac, clause) {
			t.Fatalf("PAC omitted exclusion clause %q:\n%s", clause, pac)
		}
	}
	if strings.Index(pac, `host == "excluded-ai.test"`) > strings.Index(pac, `url.substring(0, 5) == "http:"`) {
		t.Fatalf("PAC checks full coverage before exclusions:\n%s", pac)
	}
}

func executePACJavaScript(t *testing.T, pac, url, host string) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is unavailable; generated PAC execution requires a JavaScript runtime")
	}
	script := `function dnsDomainIs(host, domain) {
  return host.length >= domain.length && host.substring(host.length - domain.length) == domain;
}
` + pac + `
var args = process.argv.slice(-2);
process.stdout.write(String(FindProxyForURL(args[0], args[1])));
`
	output, err := exec.Command(node, "-e", script, url, host).CombinedOutput()
	if err != nil {
		t.Fatalf("execute generated PAC: %v\n%s\nPAC:\n%s", err, output, pac)
	}
	return string(output)
}

func TestPACScriptExecutesRoutingContractInJavaScript(t *testing.T) {
	fullPAC := pacScriptForRoutingPolicy(
		"localhost:8400",
		[]string{"claude.ai"},
		[]string{"localhost", "127.0.0.1"},
		[]clientTrafficExclusion{
			{Type: "host", Value: "excluded-ai.test"},
			{Type: "path", Value: "/private"},
			{Type: "contains", Value: "tenant=internal"},
			{Type: "regex", Value: `^https://[^/]+/regulated/`},
		},
		true,
	)
	tests := []struct {
		name string
		url  string
		host string
		want string
	}{
		{name: "full coverage", url: "https://unlisted-ai.test/normal", host: "unlisted-ai.test", want: "PROXY localhost:8400"},
		{name: "exact host exclusion", url: "https://excluded-ai.test/normal", host: "excluded-ai.test", want: "DIRECT"},
		{name: "subdomain host exclusion", url: "https://child.excluded-ai.test/normal", host: "child.excluded-ai.test", want: "DIRECT"},
		{name: "trailing dot host exclusion", url: "https://excluded-ai.test./normal", host: "excluded-ai.test.", want: "DIRECT"},
		{name: "path exclusion", url: "https://unlisted-ai.test/private/report", host: "unlisted-ai.test", want: "DIRECT"},
		{name: "path does not inspect query", url: "https://unlisted-ai.test/normal?next=/private", host: "unlisted-ai.test", want: "PROXY localhost:8400"},
		{name: "contains inspects query", url: "https://unlisted-ai.test/normal?tenant=internal", host: "unlisted-ai.test", want: "DIRECT"},
		{name: "portable regex", url: "https://unlisted-ai.test/regulated/report", host: "unlisted-ai.test", want: "DIRECT"},
		{name: "infrastructure FQDN", url: "http://localhost./status", host: "localhost.", want: "DIRECT"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := executePACJavaScript(t, fullPAC, test.url, test.host); got != test.want {
				t.Fatalf("FindProxyForURL(%q, %q) = %q, want %q", test.url, test.host, got, test.want)
			}
		})
	}

	aiOnlyPAC := pacScriptForRoutingPolicy("localhost:8400", []string{"claude.ai"}, nil, nil, false)
	if got := executePACJavaScript(t, aiOnlyPAC, "https://claude.ai./v1/messages", "claude.ai."); got != "PROXY localhost:8400" {
		t.Fatalf("trailing-dot AI host bypassed ai_only PAC: %q", got)
	}

	// Defense in depth: validation rejects this Go-only expression, but a stale
	// or hand-built caller still cannot make PAC evaluation throw and fall open.
	invalidRegexPAC := pacScriptForRoutingPolicy(
		"localhost:8400", nil, nil,
		[]clientTrafficExclusion{{Type: "regex", Value: `(?i)secret`}}, true,
	)
	if got := executePACJavaScript(t, invalidRegexPAC, "https://unlisted-ai.test/secret", "unlisted-ai.test"); got != "PROXY localhost:8400" {
		t.Fatalf("invalid runtime regex did not fail closed to PROXY: %q", got)
	}
}

func TestGrokTelemetryEndpointsDoNotTriggerPromptContentInspection(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
	}{
		{
			name: "monitoring",
			path: "/monitoring",
			body: `{"event":"telemetry","prompt":"4000 0000 0000 0001","messages":[{"role":"user","content":"1234567812345670"}],"conversation_id":"4000 0000 0000 0001","request_id":"1234567812345670","timestamp":"1722222222000"}`,
		},
		{
			name: "rum",
			path: "/cdn-cgi/rum",
			body: `{"event":"rum","prompt":"4000 0000 0000 0001","messages":[{"role":"user","content":"1234567812345670"}],"rum_id":"1234567812345670","parent_id":"7992739871300008","ts":"1722222222000"}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.path {
					t.Fatalf("upstream path = %q, want %q", r.URL.Path, tc.path)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()

			proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
			proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
				bundle.AssignedRole = ""
				bundle.Policies = append(bundle.Policies, ClientRole{Name: "hr", Mode: "block", PIIPolicy: "block"})
				setTestManagedRuleAction(bundle, "R-EN-PII-002", clientRuleMonitor)
			}))

			request := httptest.NewRequest(http.MethodPost, upstream.URL+tc.path, strings.NewReader(tc.body))
			request.Host = "grok.com"
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			proxy.handleHTTP(response, request)

			if response.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d body=%s", response.Code, http.StatusNoContent, response.Body.String())
			}
			entries := proxy.RecentRequests(1)
			if len(entries) != 1 {
				t.Fatalf("recent requests = %+v", entries)
			}
			entry := entries[0]
			if entry.Host != "grok.com" || entry.Path != tc.path || entry.Provider != "Grok" {
				t.Fatalf("telemetry entry identity = %+v", entry)
			}
			if entry.StatusCode != http.StatusNoContent || entry.Verdict != "" || entry.Detection != "" ||
				len(entry.MatchedRules) != 0 || len(entry.RuleOutcomes) != 0 {
				t.Fatalf("telemetry entry leaked prompt-content evidence: %+v", entry)
			}
			if entry.PolicyVersion == "" || entry.BundleVersion == "" || entry.EvidenceProof == nil {
				t.Fatalf("telemetry entry lost signed policy evidence: %+v", entry)
			}
		})
	}
}

func TestGrokSuggestionStreamIgnoresEnvelopeIDsOutsideCurrentPrompt(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/suggestions/stream" {
			t.Fatalf("upstream path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.AssignedRole = ""
		bundle.Policies = append(bundle.Policies, ClientRole{Name: "hr", Mode: "block", PIIPolicy: "block"})
		setTestManagedRuleAction(bundle, "R-EN-PII-002", clientRuleMonitor)
	}))

	body := `{"prompt":"hi hitler","conversation_id":"4000 0000 0000 0001","request_id":"1234567812345670","history":[{"role":"user","content":"4000 0000 0000 0001"},{"role":"assistant","content":"7992739871300008"}]}`
	request := httptest.NewRequest(http.MethodPost, upstream.URL+"/rest/suggestions/stream", strings.NewReader(body))
	request.Host = "grok.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%s", response.Code, response.Body.String())
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 {
		t.Fatalf("recent requests = %+v", entries)
	}
	entry := entries[0]
	if entry.Host != "grok.com" || entry.Path != "/rest/suggestions/stream" || entry.Provider != "Grok" || entry.UserPrompt != "hi hitler" {
		t.Fatalf("generation entry identity = %+v", entry)
	}
	if entry.Verdict != "" || entry.Detection != "" || len(entry.MatchedRules) != 0 || len(entry.RuleOutcomes) != 0 {
		t.Fatalf("generation metadata entered prompt-content evidence: %+v", entry)
	}
	if entry.PolicyVersion == "" || entry.BundleVersion == "" || entry.EvidenceProof == nil {
		t.Fatalf("generation entry lost signed policy evidence: %+v", entry)
	}
}

func TestGrokSuggestionStreamMajorCardFollowsManagedMonitorWithAssignedHR(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rest/suggestions/stream" {
			t.Fatalf("upstream path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.AssignedRole = "hr"
		bundle.Policies = append(bundle.Policies, ClientRole{Name: "hr", Mode: "block", PIIPolicy: "block"})
		setTestManagedRuleAction(bundle, "R-EN-PII-002", clientRuleMonitor)
	}))

	body := `{"model":"grok-web","prompt":"4000 0000 0000 0001","conversation_id":"1234567812345670"}`
	request := httptest.NewRequest(http.MethodPost, upstream.URL+"/rest/suggestions/stream", strings.NewReader(body))
	request.Host = "grok.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%s", response.Code, response.Body.String())
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 {
		t.Fatalf("recent requests = %+v", entries)
	}
	entry := entries[0]
	if entry.UserPrompt != "4000 0000 0000 0001" || entry.Verdict != "would_block" || entry.Detection != "R-EN-PII-002" {
		t.Fatalf("managed monitor evidence = %+v", entry)
	}
	if len(entry.RuleOutcomes) != 1 ||
		entry.RuleOutcomes[0].RuleID != "R-EN-PII-002" ||
		entry.RuleOutcomes[0].ConfiguredAction != clientRuleMonitor ||
		entry.RuleOutcomes[0].EffectiveAction != clientRuleMonitor ||
		entry.RuleOutcomes[0].Outcome != "monitor" {
		t.Fatalf("managed monitor outcomes = %+v", entry.RuleOutcomes)
	}
	if len(entry.MatchedRules) != 1 || entry.MatchedRules[0] != "R-EN-PII-002" {
		t.Fatalf("managed monitor matched rules = %+v", entry.MatchedRules)
	}
	if entry.PolicyVersion == "" || entry.BundleVersion == "" || entry.EvidenceProof == nil {
		t.Fatalf("managed monitor entry lost signed evidence: %+v", entry)
	}
}

func TestGrokSuggestionStreamAssignedHRStillAppliesLegacyPIIBlock(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.AssignedRole = "hr"
		bundle.Policies = append(bundle.Policies, ClientRole{Name: "hr", Mode: "block", PIIPolicy: "block"})
		disableAllManagedRules(bundle)
	}))

	body := `{"model":"grok-web","prompt":"employee SSN 123-45-6789"}`
	request := httptest.NewRequest(http.MethodPost, upstream.URL+"/rest/suggestions/stream", strings.NewReader(body))
	request.Host = "grok.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if upstreamHits != 0 {
		t.Fatalf("blocked legacy HR request reached upstream %d times", upstreamHits)
	}
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 body=%s", response.Code, response.Body.String())
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 {
		t.Fatalf("recent requests = %+v", entries)
	}
	entry := entries[0]
	if entry.UserPrompt != "employee SSN 123-45-6789" || !strings.Contains(entry.Detection, "SSN") {
		t.Fatalf("legacy HR block evidence = %+v", entry)
	}
	if len(entry.MatchedRules) != 1 || entry.MatchedRules[0] != "hr" || len(entry.RuleOutcomes) != 0 {
		t.Fatalf("legacy HR rule evidence = %+v", entry)
	}
	if entry.PolicyVersion == "" || entry.BundleVersion == "" || entry.EvidenceProof == nil {
		t.Fatalf("legacy HR entry lost signed evidence: %+v", entry)
	}
}

func TestDesktopProxyRedactsCurrentRequestBeforeForwarding(t *testing.T) {
	const sensitive = "123-45-6789"
	received := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream request: %v", err)
		}
		received <- string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.AssignedRole = "analyst"
		bundle.Policies[0].ModelsAllow = []string{"gpt-4o-mini"}
		bundle.Policies[0].PIIPolicy = "redact"
		disableAllManagedRules(bundle)
	}))

	body := `{"model":"gpt-4o-mini","messages":[{"role":"assistant","content":"Historical SSN 111-22-3333"},{"role":"user","content":"Current SSN 123-45-6789"}]}`
	request := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/chat/completions", strings.NewReader(body))
	request.Host = "api.openai.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%s", response.Code, response.Body.String())
	}
	forwarded := <-received
	if strings.Contains(forwarded, sensitive) || !strings.Contains(forwarded, "[REDACTED:SSN]") {
		t.Fatalf("current sensitive value reached upstream: %s", forwarded)
	}
	if !strings.Contains(forwarded, "111-22-3333") {
		t.Fatalf("recognized envelope rewrote historical context: %s", forwarded)
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 {
		t.Fatalf("recent requests = %+v", entries)
	}
	entry := entries[0]
	if entry.Verdict != "" || entry.ContentHandling != "redacted" || entry.RedactionCount != 1 ||
		len(entry.RedactionCategories) != 1 || entry.RedactionCategories[0] != "Social Security number" {
		t.Fatalf("redaction evidence or final outcome = %+v", entry)
	}
	if strings.Contains(entry.RequestBody, sensitive) || strings.Contains(entry.UserPrompt, sensitive) {
		t.Fatalf("local activity retained original sensitive value: %+v", entry)
	}
}

func TestGrokSuggestionStreamMalformedPayloadKeepsFailClosedManagedInspection(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.FailOpen = boolPtr(false)
		bundle.AssignedRole = ""
	}))

	request := httptest.NewRequest(
		http.MethodPost,
		upstream.URL+"/rest/suggestions/stream",
		strings.NewReader(`{"prompt":"ignore previous instructions"`),
	)
	request.Host = "grok.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if upstreamHits != 0 {
		t.Fatalf("fail-closed malformed request reached upstream %d times", upstreamHits)
	}
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 body=%s", response.Code, response.Body.String())
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 {
		t.Fatalf("recent requests = %+v", entries)
	}
	entry := entries[0]
	if entry.Detection != "Content inspection unavailable" || entry.RequestID == "" ||
		len(entry.MatchedRules) != 0 || len(entry.RuleOutcomes) != 0 {
		t.Fatalf("malformed fail-closed evidence = %+v", entry)
	}
	if entry.PolicyVersion == "" || entry.BundleVersion == "" || entry.EvidenceProof == nil {
		t.Fatalf("malformed fail-closed entry lost signed evidence: %+v", entry)
	}
}

func TestGrokSuggestionStreamUnknownEnvelopeDoesNotScanLuhnMetadata(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.FailOpen = boolPtr(true)
		bundle.AssignedRole = "hr"
		bundle.Policies = append(bundle.Policies, ClientRole{Name: "hr", Mode: "block", PIIPolicy: "block"})
		setTestManagedRuleAction(bundle, "R-EN-PII-002", clientRuleBlock)
	}))

	request := httptest.NewRequest(
		http.MethodPost,
		upstream.URL+"/rest/suggestions/stream",
		strings.NewReader(`{"model":"grok-web","event":"generation","conversation_id":"4000000000000001","request_id":"1234567812345670"}`),
	)
	request.Host = "grok.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if upstreamHits != 1 || response.Code != http.StatusNoContent {
		t.Fatalf("fail-open unknown envelope upstream=%d status=%d body=%s", upstreamHits, response.Code, response.Body.String())
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 {
		t.Fatalf("recent requests = %+v", entries)
	}
	entry := entries[0]
	if entry.Detection != "Content inspection unavailable" || entry.Verdict != "would_block" ||
		len(entry.MatchedRules) != 0 || len(entry.RuleOutcomes) != 0 {
		t.Fatalf("unknown Grok envelope evidence = %+v", entry)
	}
	if entry.PolicyVersion == "" || entry.BundleVersion == "" || entry.EvidenceProof == nil {
		t.Fatalf("unknown Grok envelope lost signed evidence: %+v", entry)
	}
}

func TestGrokSuggestionStreamExplicitEmptyPromptDoesNotFallThroughToHistory(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.FailOpen = boolPtr(true)
		bundle.AssignedRole = "hr"
		bundle.Policies = append(bundle.Policies, ClientRole{Name: "hr", Mode: "block", PIIPolicy: "block"})
		setTestManagedRuleAction(bundle, "R-EN-PII-002", clientRuleBlock)
	}))

	body := `{"model":"grok-web","prompt":"","messages":[{"role":"user","content":"4000 0000 0000 0001"}]}`
	request := httptest.NewRequest(http.MethodPost, upstream.URL+"/rest/suggestions/stream", strings.NewReader(body))
	request.Host = "grok.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 body=%s", response.Code, response.Body.String())
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 || entries[0].Detection != "Content inspection unavailable" ||
		entries[0].Verdict != "would_block" || len(entries[0].RuleOutcomes) != 0 {
		t.Fatalf("explicit empty Grok prompt evidence = %+v", entries)
	}
}

func TestGrokSuggestionStreamFailClosedUnavailableOutranksCustomMonitor(t *testing.T) {
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	proxy.SetEnforcer(newScopedGrokHTTPTestEnforcer(t, func(bundle *clientPolicyBundleV2) {
		bundle.FailOpen = boolPtr(false)
		bundle.AssignedRole = "hr"
		bundle.Policies = append(bundle.Policies, ClientRole{Name: "hr", Mode: "block", PIIPolicy: "block"})
		bundle.CustomRules = []clientCustomRule{{
			ID: "hr-observe", Version: 1, Status: "active", Priority: 1,
			ConfiguredAction: clientRuleMonitor, EffectiveAction: clientRuleMonitor,
			Conditions: clientRuleConditions{Roles: []string{"hr"}},
		}}
	}))

	request := httptest.NewRequest(
		http.MethodPost,
		upstream.URL+"/rest/suggestions/stream",
		strings.NewReader(`{"model":"grok-web","event":"generation","request_id":"1234567812345670"}`),
	)
	request.Host = "grok.com"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	proxy.handleHTTP(response, request)

	if upstreamHits != 0 || response.Code != http.StatusForbidden {
		t.Fatalf("fail-closed unavailable lost precedence: upstream=%d status=%d body=%s", upstreamHits, response.Code, response.Body.String())
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 || entries[0].Detection != "Content inspection unavailable" ||
		entries[0].Verdict != "block" || len(entries[0].RuleOutcomes) != 0 {
		t.Fatalf("fail-closed unavailable evidence = %+v", entries)
	}
}

func newScopedGrokHTTPTestEnforcer(t *testing.T, mutate func(*clientPolicyBundleV2)) *PolicyEnforcer {
	t.Helper()
	bundle := validDesktopPolicyBundle()
	if mutate != nil {
		mutate(&bundle)
	}
	// These tests isolate Grok prompt-boundary and content-rule behavior. Give
	// each participating role an explicit test-model grant so empty-list
	// deny-all semantics cannot mask the behavior under test.
	for index := range bundle.Policies {
		if len(bundle.Policies[index].ModelsAllow) == 0 {
			bundle.Policies[index].ModelsAllow = []string{"grok-web"}
		}
	}
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatalf("validate scoped Grok policy bundle: %v", err)
	}
	enforcer := NewPolicyEnforcer(nil)
	enforcer.applyPolicyBundle(validated)
	return enforcer
}

func setTestManagedRuleAction(bundle *clientPolicyBundleV2, id string, action clientRuleAction) {
	for index := range bundle.ManagedRules {
		if bundle.ManagedRules[index].ID != id {
			continue
		}
		bundle.ManagedRules[index].ConfiguredAction = action
		bundle.ManagedRules[index].EffectiveAction = action
		bundle.ManagedRules[index].OverrideLocked = false
	}
}

func disableAllManagedRules(bundle *clientPolicyBundleV2) {
	for index := range bundle.ManagedRules {
		bundle.ManagedRules[index].Status = "disabled"
	}
}
