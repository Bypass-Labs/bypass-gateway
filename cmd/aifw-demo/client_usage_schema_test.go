package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/google/uuid"
)

type currentUsageTestFixture struct {
	server                   *demoServer
	tenantID                 string
	token                    string
	payload                  map[string]any
	applicationPolicyVersion string
	applicationDecision      applicationpolicy.Decision
}

func newCurrentUsageTestFixture(
	t *testing.T,
	applicationMode applicationpolicy.Mode,
	applicationIntent applicationpolicy.Intent,
	ruleIDs ...string,
) currentUsageTestFixture {
	return newCurrentUsageTestFixtureForHost(
		t, applicationMode, applicationIntent, "claude.ai", "Claude", ruleIDs...,
	)
}

func newCurrentUsageTestFixtureForHost(
	t *testing.T,
	applicationMode applicationpolicy.Mode,
	applicationIntent applicationpolicy.Intent,
	host, provider string,
	ruleIDs ...string,
) currentUsageTestFixture {
	t.Helper()
	server, org := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, server, org, "device-123")
	token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"device"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}

	snapshot, err := server.rt.policyStore.Snapshot(t.Context(), org.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	if applicationMode != "" {
		snapshot, _, err = server.rt.policyStore.Mutate(
			t.Context(),
			org.TenantID,
			testPolicyMutation(snapshot.Revision, "client-usage-application-mode-0001", "policy.application_mode"),
			func(document *tenantPolicyDocument) error {
				document.ApplicationMode = applicationMode
				if applicationIntent == applicationpolicy.IntentInherit {
					delete(document.ApplicationIntents, "claude")
				} else {
					document.ApplicationIntents["claude"] = applicationIntent
				}
				return nil
			},
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	tools, err := server.policyTools(t.Context(), org.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	applications, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		t.Fatal(err)
	}
	applicationBytes, err := json.Marshal(applications.Services)
	if err != nil {
		t.Fatal(err)
	}
	applicationHash := sha256.Sum256(applicationBytes)
	applications.Version = snapshot.Version + ".apps_" + hex.EncodeToString(applicationHash[:6])
	decision, err := applicationpolicy.Evaluate(applications, host)
	if err != nil {
		t.Fatal(err)
	}
	bundleVersion := "pb_" + strings.Repeat("0", 32)
	proof, err := issueEvidenceProof(
		server.rt.orgSigner,
		org.TenantID,
		"device-123",
		evidenceSurfacePB,
		snapshot.Version,
		bundleVersion,
	)
	if err != nil {
		t.Fatal(err)
	}

	matchedRules := make([]string, 0, len(ruleIDs)+1)
	payload := map[string]any{
		"usage_schema_version": clientUsageSchemaVersion,
		"request_id":           uuid.NewString(),
		"app_id":               org.AppID,
		"device_id":            "device-123",
		"source":               "linux",
		"provider":             provider,
		"host":                 host,
		"path":                 "/api/test",
		"status_code":          http.StatusOK,
		"verdict":              "observe",
		"policy_version":       snapshot.Version,
		"bundle_version":       bundleVersion,
		"evidence_proof":       proof,
	}
	if decision.Disposition != applicationpolicy.DispositionAllow {
		matchedRules = append(matchedRules, applicationPolicyMatchedRuleID)
		payload["application_policy_version"] = applications.Version
		payload["application_id"] = decision.ServiceID
		payload["application_intent"] = decision.Intent
		payload["application_disposition"] = decision.Disposition
		payload["application_reason"] = decision.ReasonCode
	}
	outcomes := make([]runtimeRuleOutcome, 0, len(ruleIDs))
	for _, ruleID := range ruleIDs {
		severity, failClosed, managed := managedRuleDefinition(ruleID)
		if !managed {
			t.Fatalf("test rule %q is not managed", ruleID)
		}
		configured := managedRuleDefaultAction(severity, failClosed)
		status := ruleStatusActive
		if control, exists := snapshot.Document.ManagedRules[ruleID]; exists {
			configured, status = control.ConfiguredAction, control.Status
		}
		if status != ruleStatusActive {
			t.Fatalf("test rule %q is not active", ruleID)
		}
		effective, overridden := effectiveRuleAction(configured, snapshot.Document.RuleActionOverride, false)
		matchedRules = append(matchedRules, ruleID)
		outcomes = append(outcomes, runtimeRuleOutcome{
			RuleID: ruleID, RuleVersion: builtin.MustLoad().Version,
			ConfiguredAction: configured, EffectiveAction: effective, Outcome: string(effective),
			OverrideApplied: overridden,
		})
	}
	payload["matched_rules"] = matchedRules
	payload["rule_outcomes"] = outcomes
	return currentUsageTestFixture{
		server: server, tenantID: org.TenantID, token: token, payload: payload,
		applicationPolicyVersion: applications.Version, applicationDecision: decision,
	}
}

func postCurrentUsageTestFixture(t *testing.T, fixture currentUsageTestFixture) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(fixture.payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+fixture.token)
	res := httptest.NewRecorder()
	fixture.server.handleClientUsage(res, req)
	return res
}

func TestClientUsageStampsEventTimePolicyRole(t *testing.T) {
	fixture := newCurrentUsageTestFixture(t, applicationpolicy.ModeDenylist, applicationpolicy.IntentInherit)
	if !fixture.server.rt.fleetStore.SetDeviceRole(fixture.tenantID, "device-123", "finance") {
		t.Fatal("assign finance role")
	}
	fixture.payload["policy_role"] = "finance"
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("finance usage status = %d, body = %s", res.Code, res.Body.String())
	}

	if !fixture.server.rt.fleetStore.SetDeviceRole(fixture.tenantID, "device-123", "engineering") {
		t.Fatal("assign engineering role")
	}
	fixture.payload["request_id"] = uuid.NewString()
	fixture.payload["policy_role"] = "engineering"
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("engineering usage status = %d, body = %s", res.Code, res.Body.String())
	}

	// A client that has not yet synchronized the reassignment may still report
	// its previous role. Keep the event, but do not guess its policy attribution.
	fixture.payload["request_id"] = uuid.NewString()
	fixture.payload["policy_role"] = "finance"
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("stale-role usage status = %d, body = %s", res.Code, res.Body.String())
	}

	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 3 {
		t.Fatalf("activity count = %d, want 3", len(events))
	}
	if events[0].PolicyRole != "" || events[1].PolicyRole != "engineering" || events[2].PolicyRole != "finance" {
		t.Fatalf("event-time policy roles = [%q, %q, %q], want [empty, engineering, finance]", events[0].PolicyRole, events[1].PolicyRole, events[2].PolicyRole)
	}
}

func TestClientUsageSchema2AcceptsApplicationOnlyMonitorAndPersistsLinuxSource(t *testing.T) {
	fixture := newCurrentUsageTestFixture(t, "", "")
	fixture.payload["content_handling"] = "redacted"
	fixture.payload["redaction_count"] = 1
	fixture.payload["redaction_categories"] = []string{"Social Security number"}
	if fixture.applicationDecision.Disposition != applicationpolicy.DispositionMonitor {
		t.Fatalf("fixture application decision = %+v", fixture.applicationDecision)
	}
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || events[0].UsageSchemaVersion != clientUsageSchemaVersion || events[0].Source != "linux" ||
		events[0].ApplicationPolicyVersion != fixture.applicationPolicyVersion ||
		events[0].ApplicationID != fixture.applicationDecision.ServiceID ||
		events[0].ApplicationDisposition != fixture.applicationDecision.Disposition ||
		events[0].ContentHandling != "redacted" || events[0].RedactionCount != 1 ||
		len(events[0].RedactionCategories) != 1 || events[0].RedactionCategories[0] != "Social Security number" ||
		len(events[0].MatchedRules) != 1 || events[0].MatchedRules[0] != applicationPolicyMatchedRuleID ||
		len(events[0].RuleOutcomes) != 0 || events[0].EvidenceTrust != verifiedPolicyEvidenceTrust {
		t.Fatalf("application-only Linux Activity event = %+v", events)
	}
}

func TestClientUsageSchema2PersistsSanitizedCaptureHealth(t *testing.T) {
	fixture := newCurrentUsageTestFixture(t, "", "")
	fixture.payload["capture_protocol"] = "openai_responses"
	fixture.payload["capture_request_status"] = "parsed"
	fixture.payload["capture_response_status"] = "missing"
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || events[0].CaptureProtocol != "openai_responses" ||
		events[0].CaptureRequestStatus != "parsed" || events[0].CaptureResponseStatus != "missing" {
		t.Fatalf("capture health event = %+v", events)
	}

	for _, mutate := range []func(map[string]any){
		func(payload map[string]any) { payload["capture_protocol"] = "OpenAI Responses" },
		func(payload map[string]any) { delete(payload, "capture_request_status") },
		func(payload map[string]any) { payload["capture_response_status"] = "unknown" },
	} {
		invalid := newCurrentUsageTestFixture(t, "", "")
		invalid.payload["capture_protocol"] = "openai_responses"
		invalid.payload["capture_request_status"] = "parsed"
		invalid.payload["capture_response_status"] = "parsed"
		mutate(invalid.payload)
		if res := postCurrentUsageTestFixture(t, invalid); res.Code != http.StatusBadRequest {
			t.Fatalf("invalid capture health status = %d body=%s", res.Code, res.Body.String())
		}
	}
}

func TestClientUsageSchema2PersistsLabeledGeminiTokenEstimates(t *testing.T) {
	fixture := newCurrentUsageTestFixtureForHost(t, "", "", "gemini.google.com", "Gemini")
	fixture.payload["path"] = "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"
	fixture.payload["capture_protocol"] = "gemini_web"
	fixture.payload["capture_request_status"] = "parsed"
	fixture.payload["capture_response_status"] = "parsed"
	fixture.payload["user_prompt"] = "2+2"
	fixture.payload["ai_response"] = "4"
	fixture.payload["input_tokens"] = 1
	fixture.payload["output_tokens"] = 1
	fixture.payload["total_tokens"] = 2
	fixture.payload["token_usage_estimated"] = true
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || !events[0].TokenUsageEstimated || events[0].InputTokens != 1 ||
		events[0].OutputTokens != 1 || events[0].TotalTokens != 2 {
		t.Fatalf("Gemini estimated usage event = %+v", events)
	}

	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "wrong protocol", mutate: func(payload map[string]any) { payload["capture_protocol"] = "openai_responses" }},
		{name: "zero tokens", mutate: func(payload map[string]any) {
			payload["input_tokens"] = 0
			payload["output_tokens"] = 0
			payload["total_tokens"] = 0
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := newCurrentUsageTestFixtureForHost(t, "", "", "gemini.google.com", "Gemini")
			invalid.payload["capture_protocol"] = "gemini_web"
			invalid.payload["capture_request_status"] = "parsed"
			invalid.payload["capture_response_status"] = "parsed"
			invalid.payload["input_tokens"] = 1
			invalid.payload["total_tokens"] = 1
			invalid.payload["token_usage_estimated"] = true
			tc.mutate(invalid.payload)
			if res := postCurrentUsageTestFixture(t, invalid); res.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 body=%s", res.Code, res.Body.String())
			}
		})
	}
}

func TestClientUsageSchema2PersistsRawBodiesOnlyAsStructuredCaptureFallback(t *testing.T) {
	fixture := newCurrentUsageTestFixture(t, "", "")
	fixture.payload["capture_protocol"] = "openai_responses"
	fixture.payload["capture_request_status"] = "missing"
	fixture.payload["capture_response_status"] = "missing"
	fixture.payload["request_body"] = `{"input":[{"role":"user","content":"hello"}]}`
	fixture.payload["response_body"] = `{"output":[{"content":"hello back"}]}`
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || events[0].RequestBody != fixture.payload["request_body"] ||
		events[0].ResponseBody != fixture.payload["response_body"] {
		t.Fatalf("raw fallback bodies = %+v", events)
	}

	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "duplicates structured prompt", mutate: func(payload map[string]any) { payload["user_prompt"] = "hello" }},
		{name: "claims parsed request", mutate: func(payload map[string]any) { payload["capture_request_status"] = "parsed" }},
		{name: "truncation without body", mutate: func(payload map[string]any) {
			delete(payload, "request_body")
			payload["request_body_truncated"] = true
		}},
		{name: "over capture limit", mutate: func(payload map[string]any) {
			payload["request_body"] = strings.Repeat("x", maxUsageFallbackBodyRunes+1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := newCurrentUsageTestFixture(t, "", "")
			invalid.payload["capture_protocol"] = "openai_responses"
			invalid.payload["capture_request_status"] = "missing"
			invalid.payload["capture_response_status"] = "missing"
			invalid.payload["request_body"] = `{}`
			tc.mutate(invalid.payload)
			if res := postCurrentUsageTestFixture(t, invalid); res.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 body=%s", res.Code, res.Body.String())
			}
		})
	}

	t.Run("content capture opt out", func(t *testing.T) {
		t.Setenv("AIFW_DEMO_CAPTURE_CONTENT", "0")
		optedOut := newCurrentUsageTestFixture(t, "", "")
		optedOut.payload["capture_protocol"] = "openai_responses"
		optedOut.payload["capture_request_status"] = "missing"
		optedOut.payload["capture_response_status"] = "missing"
		optedOut.payload["request_body"] = `{"input":"private"}`
		optedOut.payload["response_body"] = `{"output":"private"}`
		if res := postCurrentUsageTestFixture(t, optedOut); res.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
		}
		events := optedOut.server.rt.fleetStore.RecentActivity(optedOut.tenantID, 10)
		if len(events) != 1 || events[0].RequestBody != "" || events[0].ResponseBody != "" {
			t.Fatalf("content opt-out retained raw bodies: %+v", events)
		}
	})
}

func TestClientUsageSchema2PersistsShadowAIClassification(t *testing.T) {
	fixture := newCurrentUsageTestFixtureForHost(
		t, applicationpolicy.ModeMonitor, applicationpolicy.IntentInherit,
		"noor-internal-ai.pages.dev", shadowAIProviderLabel,
	)
	if fixture.applicationDecision.ServiceID != "" || fixture.applicationDecision.Disposition != applicationpolicy.DispositionMonitor {
		t.Fatalf("shadow fixture application decision = %+v", fixture.applicationDecision)
	}
	fixture.payload["path"] = "/api/chat"
	fixture.payload["user_prompt"] = "What is the capital of Japan?"
	fixture.payload["capture_protocol"] = "generic_web_chat"
	fixture.payload["capture_request_status"] = "parsed"
	fixture.payload["capture_response_status"] = "parsed"
	fixture.payload["shadow_ai"] = true
	fixture.payload["shadow_ai_reason"] = shadowAIUnregisteredReason
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || !events[0].ShadowAI || events[0].ShadowAIReason != shadowAIUnregisteredReason ||
		events[0].Provider != shadowAIProviderLabel || events[0].Host != "noor-internal-ai.pages.dev" ||
		events[0].CaptureProtocol != "generic_web_chat" || events[0].ApplicationID != "" {
		t.Fatalf("shadow AI Activity event = %+v", events)
	}
}

func TestClientUsageSchema2RejectsMalformedShadowAIClassification(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "missing explicit flag", mutate: func(payload map[string]any) { delete(payload, "shadow_ai") }},
		{name: "browser source", mutate: func(payload map[string]any) { payload["source"] = "extension" }},
		{name: "missing prompt", mutate: func(payload map[string]any) { delete(payload, "user_prompt") }},
		{name: "unparsed prompt", mutate: func(payload map[string]any) { payload["capture_request_status"] = "missing" }},
		{name: "unknown protocol", mutate: func(payload map[string]any) { payload["capture_protocol"] = "custom_json" }},
		{name: "wrong reason", mutate: func(payload map[string]any) { payload["shadow_ai_reason"] = "unknown_host" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCurrentUsageTestFixtureForHost(
				t, applicationpolicy.ModeMonitor, applicationpolicy.IntentInherit,
				"noor-internal-ai.pages.dev", shadowAIProviderLabel,
			)
			fixture.payload["path"] = "/api/chat"
			fixture.payload["user_prompt"] = "hello"
			fixture.payload["capture_protocol"] = "generic_web_chat"
			fixture.payload["capture_request_status"] = "parsed"
			fixture.payload["capture_response_status"] = "parsed"
			fixture.payload["shadow_ai"] = true
			fixture.payload["shadow_ai_reason"] = shadowAIUnregisteredReason
			tc.mutate(fixture.payload)
			if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 body=%s", res.Code, res.Body.String())
			}
		})
	}
}

func TestClientUsageSchema2PersistsStructuredRoleBudgetBlockEvidence(t *testing.T) {
	fixture := newCurrentUsageTestFixture(t, "", "")
	fixture.payload["status_code"] = http.StatusTooManyRequests
	fixture.payload["verdict"] = "block"
	fixture.payload["detection"] = `Role "analyst" allows 1 AI generation request per minute; retry in 60 seconds`
	fixture.payload["role_budget"] = clientRoleBudgetEvidence{
		Role: "analyst", ReasonCode: "role_rate_limit_exceeded",
		RequestsPerMinute: 1, TokensPerDay: 100000, RetryAfterSeconds: 60,
	}
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || events[0].RoleBudget == nil || events[0].RoleBudget.Role != "analyst" ||
		events[0].RoleBudget.ReasonCode != "role_rate_limit_exceeded" ||
		events[0].RoleBudget.RequestsPerMinute != 1 || events[0].RoleBudget.TokensPerDay != 100000 ||
		events[0].RoleBudget.RetryAfterSeconds != 60 || len(events[0].RuleOutcomes) != 0 ||
		events[0].EvidenceTrust != verifiedPolicyEvidenceTrust {
		t.Fatalf("role-budget Activity event = %+v", events)
	}
}

func TestClientUsageSchema2RejectsMalformedRoleBudgetEvidence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "unknown reason", mutate: func(payload map[string]any) {
			payload["role_budget"].(map[string]any)["reason_code"] = "some_other_limit"
		}},
		{name: "missing role", mutate: func(payload map[string]any) {
			payload["role_budget"].(map[string]any)["role"] = ""
		}},
		{name: "rate without limit", mutate: func(payload map[string]any) {
			payload["role_budget"].(map[string]any)["requests_per_minute"] = 0
		}},
		{name: "rate without retry", mutate: func(payload map[string]any) {
			payload["role_budget"].(map[string]any)["retry_after_seconds"] = 0
		}},
		{name: "wrong response status", mutate: func(payload map[string]any) {
			payload["status_code"] = http.StatusForbidden
		}},
		{name: "not blocked", mutate: func(payload map[string]any) {
			payload["verdict"] = "observe"
		}},
		{name: "browser source", mutate: func(payload map[string]any) {
			payload["source"] = "extension"
		}},
		{name: "missing recorded reason", mutate: func(payload map[string]any) {
			delete(payload, "detection")
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCurrentUsageTestFixture(t, "", "")
			fixture.payload["status_code"] = http.StatusTooManyRequests
			fixture.payload["verdict"] = "block"
			fixture.payload["detection"] = `Role "analyst" allows 1 AI generation request per minute; retry in 60 seconds`
			fixture.payload["role_budget"] = map[string]any{
				"role": "analyst", "reason_code": "role_rate_limit_exceeded",
				"requests_per_minute": 1, "tokens_per_day": 100000, "retry_after_seconds": 60,
			}
			tc.mutate(fixture.payload)
			if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 body=%s", res.Code, res.Body.String())
			}
			if events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10); len(events) != 0 {
				t.Fatalf("invalid role-budget evidence reached Activity: %+v", events)
			}
		})
	}
}

func TestClientUsageSchema2AcceptsApplicationAndManagedEvidence(t *testing.T) {
	fixture := newCurrentUsageTestFixture(t, "", "", "R-EN-PE-001")
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || len(events[0].MatchedRules) != 2 || len(events[0].RuleOutcomes) != 1 ||
		events[0].MatchedRules[0] != applicationPolicyMatchedRuleID ||
		events[0].MatchedRules[1] != events[0].RuleOutcomes[0].RuleID {
		t.Fatalf("combined application/rule Activity event = %+v", events)
	}
}

func TestClientUsageSchema2RejectsMissingForgedAndMismatchedApplicationEvidence(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(currentUsageTestFixture)
		want   int
	}{
		{
			name: "all application evidence omitted",
			mutate: func(f currentUsageTestFixture) {
				f.payload["matched_rules"] = []string{}
				for _, key := range []string{"application_policy_version", "application_id", "application_intent", "application_disposition", "application_reason"} {
					delete(f.payload, key)
				}
			},
			want: http.StatusConflict,
		},
		{
			name: "one application field missing",
			mutate: func(f currentUsageTestFixture) {
				delete(f.payload, "application_reason")
			},
			want: http.StatusBadRequest,
		},
		{
			name: "application identity forged",
			mutate: func(f currentUsageTestFixture) {
				f.payload["application_id"] = "forged-application"
			},
			want: http.StatusConflict,
		},
		{
			name: "application version mismatched",
			mutate: func(f currentUsageTestFixture) {
				f.payload["application_policy_version"] = f.applicationPolicyVersion + "-forged"
			},
			want: http.StatusConflict,
		},
		{
			name: "application disposition mismatched",
			mutate: func(f currentUsageTestFixture) {
				f.payload["application_disposition"] = applicationpolicy.DispositionBlock
				f.payload["application_reason"] = "application_not_allowlisted"
			},
			want: http.StatusConflict,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCurrentUsageTestFixture(t, "", "")
			tc.mutate(fixture)
			res := postCurrentUsageTestFixture(t, fixture)
			if res.Code != tc.want {
				t.Fatalf("status = %d, want %d body=%s", res.Code, tc.want, res.Body.String())
			}
			if events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10); len(events) != 0 {
				t.Fatalf("rejected application evidence reached Activity: %+v", events)
			}
		})
	}
}

func TestClientUsageSchema2AcceptsVerifiedAllowedInheritApplicationObservation(t *testing.T) {
	fixture := newCurrentUsageTestFixture(
		t, applicationpolicy.ModeDenylist, applicationpolicy.IntentInherit,
	)
	if fixture.applicationDecision.Disposition != applicationpolicy.DispositionAllow {
		t.Fatalf("fixture application decision = %+v", fixture.applicationDecision)
	}
	if fixture.applicationDecision.Intent != applicationpolicy.IntentInherit ||
		fixture.applicationDecision.ReasonCode != "application_not_denylisted" {
		t.Fatalf("fixture application decision = %+v", fixture.applicationDecision)
	}
	fixture.payload["verdict"] = "allow"
	fixture.payload["matched_rules"] = []string{}
	fixture.payload["application_policy_version"] = fixture.applicationPolicyVersion
	fixture.payload["application_id"] = fixture.applicationDecision.ServiceID
	fixture.payload["application_intent"] = fixture.applicationDecision.Intent
	fixture.payload["application_disposition"] = fixture.applicationDecision.Disposition
	fixture.payload["application_reason"] = fixture.applicationDecision.ReasonCode
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || events[0].Verdict != "allow" ||
		events[0].ApplicationPolicyVersion != fixture.applicationPolicyVersion ||
		events[0].ApplicationID != fixture.applicationDecision.ServiceID ||
		events[0].ApplicationIntent != applicationpolicy.IntentInherit ||
		events[0].ApplicationDisposition != applicationpolicy.DispositionAllow ||
		events[0].ApplicationReason != "application_not_denylisted" ||
		len(events[0].MatchedRules) != 0 || len(events[0].RuleOutcomes) != 0 ||
		events[0].EvidenceTrust != verifiedPolicyEvidenceTrust {
		t.Fatalf("verified allowed-inherit Activity event = %+v", events)
	}
}

func TestClientUsageSchema2RejectsMismatchedAllowedApplicationObservation(t *testing.T) {
	fixture := newCurrentUsageTestFixture(
		t, applicationpolicy.ModeDenylist, applicationpolicy.IntentInherit,
	)
	fixture.payload["verdict"] = "allow"
	fixture.payload["matched_rules"] = []string{}
	fixture.payload["application_policy_version"] = fixture.applicationPolicyVersion
	fixture.payload["application_id"] = fixture.applicationDecision.ServiceID
	fixture.payload["application_intent"] = fixture.applicationDecision.Intent
	fixture.payload["application_disposition"] = fixture.applicationDecision.Disposition
	fixture.payload["application_reason"] = "application_allowlisted"
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 body=%s", res.Code, res.Body.String())
	}
	if events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10); len(events) != 0 {
		t.Fatalf("mismatched allowed application evidence reached Activity: %+v", events)
	}
}

func TestClientUsageSchema2AcceptsAllowedDecisionWithoutApplicationObservation(t *testing.T) {
	fixture := newCurrentUsageTestFixture(
		t, applicationpolicy.ModeAllowlist, applicationpolicy.IntentAllow,
	)
	if fixture.applicationDecision.Disposition != applicationpolicy.DispositionAllow {
		t.Fatalf("fixture application decision = %+v", fixture.applicationDecision)
	}
	fixture.payload["verdict"] = ""
	if matched := fixture.payload["matched_rules"].([]string); len(matched) != 0 {
		t.Fatalf("allowed payload contains an application observation: %v", matched)
	}
	for _, key := range []string{
		"application_policy_version", "application_id", "application_intent", "application_disposition", "application_reason",
	} {
		if _, exists := fixture.payload[key]; exists {
			t.Fatalf("allowed payload contains %q", key)
		}
	}
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || events[0].UsageSchemaVersion != clientUsageSchemaVersion || events[0].Source != "linux" ||
		events[0].PolicyVersion == "" || events[0].BundleVersion == "" || events[0].EvidenceTrust != verifiedPolicyEvidenceTrust ||
		events[0].Verdict != "" || events[0].Detection != "" ||
		len(events[0].MatchedRules) != 0 || len(events[0].RuleOutcomes) != 0 ||
		events[0].ApplicationPolicyVersion != "" || events[0].ApplicationID != "" ||
		events[0].ApplicationDisposition != "" || events[0].ApplicationReason != "" {
		t.Fatalf("allowed Linux Activity event = %+v", events)
	}
}

func TestClientUsageSchema2AcceptsUnlistedAllowlistBlockWithCanonicalProvider(t *testing.T) {
	fixture := newCurrentUsageTestFixtureForHost(
		t,
		applicationpolicy.ModeAllowlist,
		applicationpolicy.IntentAllow,
		"unlisted-ai.test",
		"unlisted-application",
	)
	if fixture.applicationDecision.Disposition != applicationpolicy.DispositionBlock ||
		fixture.applicationDecision.ServiceID != "" || fixture.applicationDecision.Intent != applicationpolicy.IntentInherit ||
		fixture.applicationDecision.ReasonCode != "application_not_allowlisted" {
		t.Fatalf("unlisted application decision = %+v", fixture.applicationDecision)
	}
	fixture.payload["status_code"] = http.StatusForbidden
	fixture.payload["verdict"] = "block"
	if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
	}
	events := fixture.server.rt.fleetStore.RecentActivity(fixture.tenantID, 10)
	if len(events) != 1 || events[0].UsageSchemaVersion != clientUsageSchemaVersion || events[0].Source != "linux" ||
		events[0].Provider != "unlisted-application" || events[0].Host != "unlisted-ai.test" ||
		events[0].StatusCode != http.StatusForbidden || events[0].Verdict != "block" ||
		events[0].ApplicationPolicyVersion != fixture.applicationPolicyVersion || events[0].ApplicationID != "" ||
		events[0].ApplicationIntent != applicationpolicy.IntentInherit ||
		events[0].ApplicationDisposition != applicationpolicy.DispositionBlock ||
		events[0].ApplicationReason != "application_not_allowlisted" ||
		len(events[0].MatchedRules) != 1 || events[0].MatchedRules[0] != applicationPolicyMatchedRuleID ||
		len(events[0].RuleOutcomes) != 0 || events[0].EvidenceTrust != verifiedPolicyEvidenceTrust {
		t.Fatalf("unlisted allowlist Activity event = %+v", events)
	}
}

func TestClientUsageSchema2KeepsManagedCustomIdentityAndOrderStrict(t *testing.T) {
	t.Run("arbitrary pseudo id with outcome", func(t *testing.T) {
		fixture := newCurrentUsageTestFixture(t, "", "")
		fixture.payload["matched_rules"] = []string{applicationPolicyMatchedRuleID, "forged-pseudo-rule"}
		fixture.payload["rule_outcomes"] = []runtimeRuleOutcome{{
			RuleID: "forged-pseudo-rule", RuleVersion: "1", ConfiguredAction: ruleActionMonitor,
			EffectiveAction: ruleActionMonitor, Outcome: string(ruleActionMonitor),
		}}
		if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409 body=%s", res.Code, res.Body.String())
		}
	})
	t.Run("matched id without outcome", func(t *testing.T) {
		fixture := newCurrentUsageTestFixture(t, "", "", "R-EN-PE-001")
		fixture.payload["rule_outcomes"] = []runtimeRuleOutcome{}
		if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 body=%s", res.Code, res.Body.String())
		}
	})
	t.Run("outcomes reordered", func(t *testing.T) {
		fixture := newCurrentUsageTestFixture(t, "", "", "R-EN-PE-001", "R-EN-PI-001")
		outcomes := fixture.payload["rule_outcomes"].([]runtimeRuleOutcome)
		fixture.payload["rule_outcomes"] = []runtimeRuleOutcome{outcomes[1], outcomes[0]}
		if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 body=%s", res.Code, res.Body.String())
		}
	})
	t.Run("signed precedence accepted", func(t *testing.T) {
		fixture := newCurrentUsageTestFixture(t, "", "", "R-EN-PE-001", "R-EN-PI-001")
		if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
		}
	})
	t.Run("matched rules and outcomes jointly reordered", func(t *testing.T) {
		fixture := newCurrentUsageTestFixture(t, "", "", "R-EN-PE-001", "R-EN-PI-001")
		outcomes := fixture.payload["rule_outcomes"].([]runtimeRuleOutcome)
		fixture.payload["matched_rules"] = []string{
			applicationPolicyMatchedRuleID, outcomes[1].RuleID, outcomes[0].RuleID,
		}
		fixture.payload["rule_outcomes"] = []runtimeRuleOutcome{outcomes[1], outcomes[0]}
		if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusConflict {
			t.Fatalf("status = %d, want 409 body=%s", res.Code, res.Body.String())
		}
	})
}

func TestUsageRulePrecedenceMatchesDesktopClient(t *testing.T) {
	block := usageRulePrecedence{priority: 20, effectiveAction: ruleActionBlock, ruleID: "rule-z"}
	monitor := usageRulePrecedence{priority: 20, effectiveAction: ruleActionMonitor, ruleID: "rule-a"}
	if !usageRulePrecedes(block, monitor) || usageRulePrecedes(monitor, block) {
		t.Fatal("Block did not precede Monitor at equal priority")
	}
	firstID := usageRulePrecedence{priority: 20, effectiveAction: ruleActionMonitor, ruleID: "rule-a"}
	lastID := usageRulePrecedence{priority: 20, effectiveAction: ruleActionMonitor, ruleID: "rule-z"}
	if !usageRulePrecedes(firstID, lastID) || usageRulePrecedes(lastID, firstID) {
		t.Fatal("rule ID did not provide the stable final tiebreak")
	}
	higherPriority := usageRulePrecedence{priority: 10, effectiveAction: ruleActionMonitor, ruleID: "rule-z"}
	if !usageRulePrecedes(higherPriority, block) || usageRulePrecedes(block, higherPriority) {
		t.Fatal("lower numeric priority did not win before action")
	}
}

func TestClientUsageSchemaAndSourceCompatibility(t *testing.T) {
	t.Run("legacy omitted schema", func(t *testing.T) {
		server, org := newClientUsageAuthTestServer(t)
		registerTokenTestDevice(t, server, org, "device-123")
		token, err := server.rt.orgSigner.SignDevice("user@example.com", org.TenantID, []string{"device"}, "device-123")
		if err != nil {
			t.Fatal(err)
		}
		body := `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","matched_rules":["legacy-self-reported-rule"]}`
		req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		server.handleClientUsage(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", res.Code, res.Body.String())
		}
		events := server.rt.fleetStore.RecentActivity(org.TenantID, 10)
		if len(events) != 1 || events[0].Source != "unknown" || events[0].UsageSchemaVersion != 0 {
			t.Fatalf("legacy Activity event = %+v", events)
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "unknown schema", mutate: func(payload map[string]any) { payload["usage_schema_version"] = 99 }},
		{name: "missing current source", mutate: func(payload map[string]any) { delete(payload, "source") }},
		{name: "arbitrary source", mutate: func(payload map[string]any) { payload["source"] = "desktop" }},
		{name: "arbitrary content handling", mutate: func(payload map[string]any) { payload["content_handling"] = "masked" }},
		{name: "redacted without evidence", mutate: func(payload map[string]any) { payload["content_handling"] = "redacted" }},
		{name: "redaction count without handling", mutate: func(payload map[string]any) { payload["redaction_count"] = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newCurrentUsageTestFixture(t, "", "")
			tc.mutate(fixture.payload)
			if res := postCurrentUsageTestFixture(t, fixture); res.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 body=%s", res.Code, res.Body.String())
			}
		})
	}
}
