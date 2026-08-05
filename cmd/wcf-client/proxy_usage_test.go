package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/google/uuid"
)

func TestReportUsageUsesEnrolledDeviceID(t *testing.T) {
	previousVersion := version
	version = "1.2.3-test"
	t.Cleanup(func() { version = previousVersion })
	received := make(chan map[string]any, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/client/usage" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer access-token" {
			t.Errorf("authorization = %q", got)
		}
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

	cfg := &Config{
		Mode:         "org",
		TenantURL:    server.URL,
		AppID:        "app-id",
		DeviceID:     "stable-device-123",
		AuthToken:    "access-token",
		RefreshToken: "refresh-token",
		path:         filepath.Join(t.TempDir(), "config.json"),
	}
	proxy := &Proxy{cfg: cfg}
	proxy.reportUsageAsync(RequestEntry{
		RequestID:                "de305d5475b4431badb2eb6b9e546014",
		Provider:                 "OpenAI",
		Host:                     "api.openai.com",
		StatusCode:               200,
		Verdict:                  "would_block",
		Detection:                "rule matched",
		ContentHandling:          "redacted",
		RedactionCount:           1,
		RedactionCategories:      []string{"Social Security number"},
		MatchedRules:             []string{"application-policy", "rule-1"},
		PolicyVersion:            "pv_7_0123456789abcdef",
		BundleVersion:            "pb_0123456789abcdef",
		PolicyRole:               "engineering",
		ApplicationPolicyVersion: "pv_7_0123456789abcdef.apps_0123456789ab",
		ApplicationID:            "openai",
		ApplicationIntent:        "block",
		ApplicationDisposition:   "monitor",
		ApplicationReason:        "application_monitor_only",
		EvidenceProof: &clientEvidenceProof{
			Version: "1", KeyID: "test-key",
			Signature: base64.RawURLEncoding.EncodeToString(make([]byte, 64)),
		},
		RuleOutcomes: []PolicyRuleOutcome{{
			RuleID: "rule-1", RuleVersion: "3", ConfiguredAction: clientRuleMonitor,
			EffectiveAction: clientRuleBlock, Outcome: "block", OverrideApplied: true,
		}},
	})

	select {
	case payload := <-received:
		if got := payload["device_id"]; got != "stable-device-123" {
			t.Fatalf("device_id = %v, want stable enrollment id", got)
		}
		if got := payload["request_id"]; got != "de305d54-75b4-431b-adb2-eb6b9e546014" {
			t.Fatalf("request_id = %v, want canonical gateway id", got)
		}
		if got := payload["version"]; got != "1.2.3-test" {
			t.Fatalf("version = %v", got)
		}
		if payload["usage_schema_version"] != float64(clientUsageSchemaVersion) {
			t.Fatalf("usage schema = %#v", payload["usage_schema_version"])
		}
		if got := payload["source"]; got != desktopUsageSource() || got == "" {
			t.Fatalf("source = %v, want current desktop OS", got)
		}
		if payload["verdict"] != "would_block" || payload["detection"] != "rule matched" {
			t.Fatalf("enforcement metadata = %+v", payload)
		}
		categories, ok := payload["redaction_categories"].([]any)
		if payload["content_handling"] != "redacted" || payload["redaction_count"] != float64(1) ||
			!ok || len(categories) != 1 || categories[0] != "Social Security number" {
			t.Fatalf("redaction evidence = %+v", payload)
		}
		if payload["policy_version"] != "pv_7_0123456789abcdef" || payload["bundle_version"] != "pb_0123456789abcdef" || payload["policy_role"] != "engineering" {
			t.Fatalf("policy evidence versions = %+v", payload)
		}
		proof, ok := payload["evidence_proof"].(map[string]any)
		if !ok || proof["version"] != "1" || proof["key_id"] != "test-key" {
			t.Fatalf("evidence proof = %#v", payload["evidence_proof"])
		}
		outcomes, ok := payload["rule_outcomes"].([]any)
		if !ok || len(outcomes) != 1 || outcomes[0].(map[string]any)["override_applied"] != true {
			t.Fatalf("structured rule outcomes = %#v", payload["rule_outcomes"])
		}
		if payload["application_policy_version"] != "pv_7_0123456789abcdef.apps_0123456789ab" ||
			payload["application_id"] != "openai" || payload["application_intent"] != "block" ||
			payload["application_disposition"] != "monitor" ||
			payload["application_reason"] != "application_monitor_only" {
			t.Fatalf("structured application evidence = %+v", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("usage report was not sent")
	}
}

func TestReportUsageSendsBoundedRawBodiesOnlyWhenStructuredCaptureIsUnavailable(t *testing.T) {
	received := make(chan map[string]any, 2)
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
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
	}, nil)
	base := RequestEntry{
		Provider: "OpenAI", Host: "api.openai.com", Path: "/v1/responses", StatusCode: http.StatusOK,
		PolicyVersion: "pv_7_0123456789abcdef", BundleVersion: "pb_0123456789abcdef", Verdict: "allow",
		RequestBody:  `{"input":[{"role":"user","content":[{"type":"input_text","text":"hello"}]}]}`,
		ResponseBody: `{"output":[{"content":[{"type":"output_text","text":"hello back"}]}]}`,
	}
	base.RequestID = uuid.NewString()
	proxy.reportUsageAsync(base)
	structured := base
	structured.RequestID = uuid.NewString()
	structured.UserPrompt = "hello"
	structured.AIResponse = "hello back"
	proxy.reportUsageAsync(structured)

	var rawPayload, structuredPayload map[string]any
	for range 2 {
		select {
		case payload := <-received:
			if payload["user_prompt"] == "hello" {
				structuredPayload = payload
			} else {
				rawPayload = payload
			}
		case <-time.After(time.Second):
			t.Fatal("usage report was not sent")
		}
	}
	if rawPayload["request_body"] != base.RequestBody || rawPayload["response_body"] != base.ResponseBody {
		t.Fatalf("raw fallback bodies = request %#v response %#v", rawPayload["request_body"], rawPayload["response_body"])
	}
	if rawPayload["capture_request_status"] != "missing" || rawPayload["capture_response_status"] != "missing" {
		t.Fatalf("raw fallback capture status = %+v", rawPayload)
	}
	if _, exists := structuredPayload["request_body"]; exists {
		t.Fatalf("structured payload duplicated request body: %+v", structuredPayload)
	}
	if _, exists := structuredPayload["response_body"]; exists {
		t.Fatalf("structured payload duplicated response body: %+v", structuredPayload)
	}

	longBody := strings.Repeat("x", maxUsageFallbackBodyRunes+1)
	got, truncated := usageFallbackBody(longBody, "")
	if !truncated || len([]rune(got)) != maxUsageFallbackBodyRunes {
		t.Fatalf("bounded fallback = %d runes, truncated=%v", len([]rune(got)), truncated)
	}
}

func TestReportUsageSendsGeminiWebCaptureAndEstimatedTokenEvidence(t *testing.T) {
	received := make(chan map[string]any, 1)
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
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
	}, nil)
	proxy.reportUsageAsync(RequestEntry{
		RequestID: uuid.NewString(), Provider: "Gemini", Host: "gemini.google.com",
		Path:       "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
		StatusCode: http.StatusOK, PolicyVersion: "pv_7_0123456789abcdef", BundleVersion: "pb_0123456789abcdef",
		UserPrompt: "2+2", AIResponse: "4", IsConversation: true,
		InputTokens: 1, OutputTokens: 1, TotalTokens: 2, TokenUsageEstimated: true,
	})

	select {
	case payload := <-received:
		if payload["capture_protocol"] != "gemini_web" || payload["capture_request_status"] != "parsed" ||
			payload["capture_response_status"] != "parsed" || payload["user_prompt"] != "2+2" ||
			payload["ai_response"] != "4" || payload["token_usage_estimated"] != true ||
			payload["input_tokens"] != float64(1) || payload["output_tokens"] != float64(1) {
			t.Fatalf("Gemini usage payload = %+v", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("Gemini usage report was not sent")
	}
}

func TestReportUsageClassifiesNoorStyleShadowAI(t *testing.T) {
	received := make(chan map[string]any, 1)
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
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
	}, nil)
	proxy.reportUsageAsync(RequestEntry{
		RequestID: uuid.NewString(), Host: "noor-internal-ai.pages.dev", Method: http.MethodPost, Path: "/api/chat",
		StatusCode: http.StatusOK, PolicyVersion: "pv_7_0123456789abcdef", BundleVersion: "pb_0123456789abcdef",
		RequestBody: `{"messages":[{"role":"user","content":"hello from Noor"}]}`,
		AIResponse:  "hello", Verdict: "observe",
	})

	select {
	case payload := <-received:
		if payload["provider"] != shadowAIUsageProvider || payload["shadow_ai"] != true ||
			payload["shadow_ai_reason"] != shadowAIUnregisteredReason ||
			payload["capture_protocol"] != "generic_web_chat" || payload["capture_request_status"] != "parsed" {
			t.Fatalf("shadow AI payload = %+v", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("shadow AI usage report was not sent")
	}
}

func TestReportUsageWithoutPolicyStillSendsDesktopSource(t *testing.T) {
	received := make(chan map[string]any, 1)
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

	proxy := &Proxy{cfg: &Config{
		Mode: "org", TenantURL: server.URL, AppID: "app-id", DeviceID: "device-123",
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
	}}
	proxy.reportUsageAsync(RequestEntry{
		RequestID: uuid.NewString(), Provider: "OpenAI", Host: "api.openai.com",
		Method: http.MethodPost, Path: "/v1/chat/completions", UserPrompt: "hello", StatusCode: http.StatusOK,
	})

	select {
	case payload := <-received:
		if payload["source"] != desktopUsageSource() || payload["source"] == "" {
			t.Fatalf("legacy-evidence desktop source = %#v", payload["source"])
		}
		if _, exists := payload["usage_schema_version"]; exists {
			t.Fatalf("policy-free report unexpectedly changed schemas: %+v", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("usage report was not sent")
	}
}

func TestAllowedApplicationReportsCurrentDesktopSchemaWithoutObservation(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentAllow)
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	enforcer := NewPolicyEnforcer(nil)
	enforcer.applyPolicyBundle(validated)

	received := make(chan map[string]any, 1)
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
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
	}, nil)
	proxy.SetEnforcer(enforcer)
	verdict, policyVersion, bundleVersion := proxy.currentApplicationDecision("example.ai", true)
	if verdict != nil || policyVersion != bundle.PolicyVersion || bundleVersion != bundle.BundleVersion {
		t.Fatalf("Allow decision = %+v policy=%q bundle=%q", verdict, policyVersion, bundleVersion)
	}
	entry := RequestEntry{
		RequestID: uuid.NewString(), Provider: "OpenAI", Host: "example.ai", Path: "/v1/responses",
		StatusCode: http.StatusOK, UserPrompt: "customer prompt", AIResponse: "model response",
	}
	applyApplicationEvidence(&entry, applicationEvidenceWithIdentity(verdict, policyVersion, bundleVersion, enforcer.EvidenceProof(policyVersion, bundleVersion), bundle.AssignedRole))
	if entry.PolicyVersion != bundle.PolicyVersion || entry.BundleVersion != bundle.BundleVersion ||
		entry.PolicyRole != bundle.AssignedRole ||
		entry.ApplicationPolicyVersion != "" || entry.Verdict != "" || entry.Detection != "" || len(entry.MatchedRules) != 0 {
		t.Fatalf("local Allow evidence contains an observation or lost identity: %+v", entry)
	}
	proxy.reportUsageAsync(entry)

	select {
	case payload := <-received:
		if payload["usage_schema_version"] != float64(clientUsageSchemaVersion) || payload["source"] != desktopUsageSource() ||
			payload["policy_version"] != bundle.PolicyVersion || payload["bundle_version"] != bundle.BundleVersion || payload["policy_role"] != bundle.AssignedRole {
			t.Fatalf("allowed usage did not use current desktop schema: %+v", payload)
		}
		if payload["capture_protocol"] != "openai_responses" ||
			payload["capture_request_status"] != "parsed" || payload["capture_response_status"] != "parsed" {
			t.Fatalf("allowed usage capture health = %+v", payload)
		}
		matched, ok := payload["matched_rules"].([]any)
		if !ok || len(matched) != 0 {
			t.Fatalf("allowed usage has matched observations: %#v", payload["matched_rules"])
		}
		for _, key := range []string{
			"application_policy_version", "application_id", "application_intent", "application_disposition", "application_reason",
		} {
			if _, exists := payload[key]; exists {
				t.Fatalf("allowed usage contains %q: %+v", key, payload)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("allowed usage report was not sent")
	}
}

func TestAllowlistUnknownHostReportsCanonicalProviderWithoutPromotingAIActivity(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.ApplicationPolicy.Mode = applicationpolicy.ModeAllowlist
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentAllow)
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	enforcer := NewPolicyEnforcer(nil)
	enforcer.applyPolicyBundle(validated)

	received := make(chan map[string]any, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/client/usage" {
			http.NotFound(w, r)
			return
		}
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
		AuthToken: "access-token", ProxyAddr: "127.0.0.1:0",
		path: filepath.Join(t.TempDir(), "config.json"),
	}, nil)
	proxy.SetEnforcer(enforcer)

	const host = "unlisted-ai.test"
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(method, "http://"+host+"/path", nil)
		request.Host = host + ":443"
		proxy.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || response.Header().Get("X-WCF-Blocked") != "true" {
			t.Fatalf("%s status=%d headers=%v body=%s", method, response.Code, response.Header(), response.Body.String())
		}
	}

	for index := 0; index < 2; index++ {
		select {
		case payload := <-received:
			if payload["provider"] != unlistedApplicationUsageProvider || payload["host"] != host ||
				payload["application_id"] != "" || payload["application_intent"] != string(applicationpolicy.IntentInherit) ||
				payload["application_disposition"] != "block" || payload["application_reason"] != "application_not_allowlisted" ||
				payload["verdict"] != "block" || payload["status_code"] != float64(http.StatusForbidden) {
				t.Fatalf("unknown-host usage payload = %+v", payload)
			}
			matched, ok := payload["matched_rules"].([]any)
			if !ok || len(matched) != 1 || matched[0] != "application-policy" {
				t.Fatalf("unknown-host matched rules = %#v", payload["matched_rules"])
			}
		case <-time.After(time.Second):
			t.Fatal("unknown-host usage report was not sent")
		}
	}

	entries := proxy.RecentRequests(10)
	if len(entries) != 2 || entries[0].Provider != "" || entries[1].Provider != "" {
		t.Fatalf("reporting sentinel leaked into local provider identity: %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.AIRequests != 0 || snapshot.Blocked != 2 {
		t.Fatalf("unknown-host block counters = %+v", snapshot)
	}
	if count := timelineRequestCount(proxy); count != 2 {
		t.Fatalf("unknown-host policy activity timeline count = %d, want 2", count)
	}
}

func TestSuccessfulUnrelatedTrafficHasNoUsageProviderFallback(t *testing.T) {
	received := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	proxy := &Proxy{cfg: &Config{
		Mode: "org", TenantURL: server.URL, AppID: "app-id", DeviceID: "device-123",
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
	}}
	entry := RequestEntry{Host: "updates.example", Action: "direct", StatusCode: http.StatusOK}
	if provider := usageReportProvider(entry); provider != "" {
		t.Fatalf("unrelated provider fallback = %q", provider)
	}
	proxy.reportUsageAsync(entry)
	select {
	case <-received:
		t.Fatal("successful unrelated traffic was reported")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestNormalizedUsageRequestIDNeverReturnsInvalidOrNilUUID(t *testing.T) {
	canonical := normalizedUsageRequestID("de305d5475b4431badb2eb6b9e546014")
	if canonical != "de305d54-75b4-431b-adb2-eb6b9e546014" {
		t.Fatalf("canonical id = %q", canonical)
	}
	for _, raw := range []string{"", "not-a-uuid", uuid.Nil.String()} {
		got := normalizedUsageRequestID(raw)
		parsed, err := uuid.Parse(got)
		if err != nil || parsed == uuid.Nil {
			t.Fatalf("normalizedUsageRequestID(%q) = %q, err=%v", raw, got, err)
		}
	}
}

func TestReportUsageFallsBackOnlyForLegacyUnknownFieldResponse(t *testing.T) {
	received := make(chan map[string]any, 3)
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode usage: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- payload
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad json"}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	proxy := &Proxy{cfg: &Config{
		Mode: "org", TenantURL: server.URL, AppID: "app-id", DeviceID: "device-123",
		AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
	}}
	entry := RequestEntry{
		RequestID: "de305d54-75b4-431b-adb2-eb6b9e546014", Provider: "OpenAI", Host: "api.openai.com",
		Path: "/v1/responses", RequestBody: `{}`, ResponseBody: `{}`,
		StatusCode: http.StatusTooManyRequests, Verdict: "block",
		Detection:     "Role \"analyst\" allows 1 AI generation request per minute; retry in 60 seconds",
		PolicyVersion: "pv_7_0123456789abcdef", BundleVersion: "pb_0123456789abcdef0123456789abcdef",
		ApplicationPolicyVersion: "pv_7_0123456789abcdef.apps_0123456789ab",
		ApplicationID:            "openai", ApplicationIntent: "block", ApplicationDisposition: "monitor",
		ApplicationReason: "application_monitor_only", MatchedRules: []string{"application-policy", "managed-rule-engine"},
		QuotaRole: "analyst", QuotaReasonCode: "role_rate_limit_exceeded",
		QuotaRequestsPerMin: 1, QuotaTokensPerDay: 100000, QuotaRetryAfterSecs: 60,
	}
	for index := 0; index < maxClientRuleEvidence; index++ {
		entry.RuleOutcomes = append(entry.RuleOutcomes, PolicyRuleOutcome{RuleID: fmt.Sprintf("rule-%02d", index)})
	}
	proxy.reportUsageAsync(entry)

	var first, second map[string]any
	select {
	case first = <-received:
	case <-time.After(time.Second):
		t.Fatal("current-schema request was not sent")
	}
	select {
	case second = <-received:
	case <-time.After(time.Second):
		t.Fatal("legacy fallback request was not sent")
	}
	if first["usage_schema_version"] != float64(clientUsageSchemaVersion) || first["source"] == nil ||
		first["application_policy_version"] == nil {
		t.Fatalf("first request did not use the current schema: %+v", first)
	}
	if first["request_body"] != `{}` || first["response_body"] != `{}` {
		t.Fatalf("current request omitted raw capture fallbacks: %+v", first)
	}
	roleBudget, ok := first["role_budget"].(map[string]any)
	if !ok || roleBudget["role"] != "analyst" || roleBudget["reason_code"] != "role_rate_limit_exceeded" ||
		roleBudget["requests_per_minute"] != float64(1) || roleBudget["tokens_per_day"] != float64(100000) ||
		roleBudget["retry_after_seconds"] != float64(60) {
		t.Fatalf("current role-budget evidence = %#v", first["role_budget"])
	}
	firstMatched, _ := first["matched_rules"].([]any)
	secondMatched, _ := second["matched_rules"].([]any)
	secondOutcomes, _ := second["rule_outcomes"].([]any)
	if len(firstMatched) != maxClientRuleEvidence+1 || len(secondMatched) != maxClientRuleEvidence ||
		len(secondOutcomes) != maxClientRuleEvidence || secondMatched[0] != "application-policy" {
		t.Fatalf("fallback evidence bounds = current matched %d legacy matched %d/outcomes %d", len(firstMatched), len(secondMatched), len(secondOutcomes))
	}
	for _, field := range []string{
		"usage_schema_version", "source", "application_policy_version", "application_id",
		"application_intent", "application_disposition", "application_reason", "capture_protocol",
		"capture_request_status", "capture_response_status", "request_body", "response_body",
		"request_body_truncated", "response_body_truncated", "role_budget",
	} {
		if _, exists := second[field]; exists {
			t.Fatalf("legacy fallback retained %q: %+v", field, second)
		}
	}
	if second["request_id"] != first["request_id"] || second["policy_version"] != first["policy_version"] ||
		second["bundle_version"] != first["bundle_version"] {
		t.Fatalf("legacy fallback changed stable evidence identity: first=%+v second=%+v", first, second)
	}
	select {
	case extra := <-received:
		t.Fatalf("unexpected third usage request: %+v", extra)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestReportUsageDoesNotDowngradePolicyRejections(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "policy conflict", status: http.StatusConflict, body: `{"error":"bad json"}`},
		{name: "unprocessable evidence", status: http.StatusUnprocessableEntity, body: `{"error":"bad json"}`},
		{name: "different bad request", status: http.StatusBadRequest, body: `{"error":"invalid policy evidence"}`},
		{name: "extra downgrade field", status: http.StatusBadRequest, body: `{"error":"bad json","code":"invalid_policy_evidence"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			received := make(chan struct{}, 2)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received <- struct{}{}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			proxy := &Proxy{cfg: &Config{
				Mode: "org", TenantURL: server.URL, AppID: "app-id", DeviceID: "device-123",
				AuthToken: "access-token", path: filepath.Join(t.TempDir(), "config.json"),
			}}
			proxy.reportUsageAsync(RequestEntry{
				Provider: "OpenAI", Host: "api.openai.com", Method: http.MethodPost,
				Path: "/v1/chat/completions", UserPrompt: "hello", PolicyVersion: "pv_7_0123456789abcdef",
				BundleVersion: "pb_0123456789abcdef0123456789abcdef",
			})
			select {
			case <-received:
			case <-time.After(time.Second):
				t.Fatal("usage request was not sent")
			}
			select {
			case <-received:
				t.Fatal("security rejection triggered a legacy downgrade")
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

func TestCurrentUsageMatchedRulesKeepsApplicationMarkerPlus64SignedOutcomes(t *testing.T) {
	entry := RequestEntry{
		ApplicationPolicyVersion: "pv_7_0123456789abcdef.apps_0123456789ab",
		MatchedRules:             []string{"application-policy", "managed-rule-engine", "forged-pseudo"},
	}
	for index := 0; index < maxClientRuleEvidence; index++ {
		entry.RuleOutcomes = append(entry.RuleOutcomes, PolicyRuleOutcome{RuleID: fmt.Sprintf("rule-%02d", index)})
	}
	matched := currentUsageMatchedRules(entry)
	if len(matched) != maxClientRuleEvidence+1 || matched[0] != "application-policy" {
		t.Fatalf("current matched-rule envelope = %d %+v", len(matched), matched)
	}
	for index, outcome := range entry.RuleOutcomes {
		if matched[index+1] != outcome.RuleID {
			t.Fatalf("matched rule %d = %q, want %q", index, matched[index+1], outcome.RuleID)
		}
	}
	for _, forbidden := range []string{"managed-rule-engine", "forged-pseudo"} {
		for _, ruleID := range matched {
			if ruleID == forbidden {
				t.Fatalf("unsigned pseudo rule %q survived current-schema projection", forbidden)
			}
		}
	}

	var collected []string
	appendMatchedRule(&collected, "application-policy")
	for index := 0; index < maxClientRuleEvidence; index++ {
		appendMatchedRule(&collected, fmt.Sprintf("rule-%02d", index))
	}
	if len(collected) != maxClientRuleEvidence+1 {
		t.Fatalf("local matched-rule capacity = %d, want %d", len(collected), maxClientRuleEvidence+1)
	}
}

func TestCurrentUsageMatchedRulesOmitsLegacyRoleAndQuotaMarkers(t *testing.T) {
	entry := RequestEntry{
		PolicyVersion: "pv_7_0123456789abcdef", BundleVersion: "pb_0123456789abcdef0123456789abcdef",
		MatchedRules: []string{"release-smoke"}, QuotaRole: "release-smoke",
	}
	if matched := currentUsageMatchedRules(entry); len(matched) != 0 {
		t.Fatalf("legacy role/quota marker entered current managed/custom evidence: %+v", matched)
	}
	// Role-budget evidence has its own structured field. Treating a role name as
	// a managed/custom rule would make the gateway reject it (and accepting
	// arbitrary pseudo-rules would weaken evidence validation).
}

func TestRecordRuntimeRuleVerdictsKeepsUnavailableVerdictWithoutUnsignedMatch(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprintf("blocked=%t", blocked), func(t *testing.T) {
			mode := "observe"
			if blocked {
				mode = "block"
			}
			item := &BlockVerdict{
				Blocked: blocked, Mode: mode, Rule: "managed-rule-engine", Type: "rule_engine_unavailable",
				Label: "Content inspection unavailable", PolicyVersion: "pv_7_0123456789abcdef",
			}
			var verdict, detection, policyVersion string
			var matched []string
			var outcomes []PolicyRuleOutcome
			winner := recordRuntimeRuleVerdicts(
				[]*BlockVerdict{item}, &verdict, &detection, &matched, &outcomes, &policyVersion,
			)
			if blocked != (winner == item) || detection == "" || policyVersion != item.PolicyVersion {
				t.Fatalf("unavailable verdict metadata = winner=%p verdict=%q detection=%q policy=%q", winner, verdict, detection, policyVersion)
			}
			if len(matched) != 0 || len(outcomes) != 0 {
				t.Fatalf("unsigned unavailable evidence leaked: matched=%v outcomes=%+v", matched, outcomes)
			}
		})
	}
}
