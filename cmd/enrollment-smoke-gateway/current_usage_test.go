package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/google/uuid"
)

// Keep this wire payload independent of smokeUsageEvent: using the receiver's
// struct to generate requests hid drift from proxy.reportUsageAsync's producer.
func currentDesktopUsagePayload(t *testing.T, credentials smokeDesktopTestCredentials, bundle smokePolicyBundle) map[string]any {
	t.Helper()
	payload := map[string]any{
		"usage_schema_version": 2, "request_id": uuid.NewString(),
		"device_id": credentials.DeviceID, "hostname": "desktop-smoke", "username": "smoke",
		"app_id": credentials.AppID, "source": smokeDesktopUsageSource(), "version": "1.2.3",
		"provider": "Claude", "model": "claude-wcf-macos-smoke", "host": "claude.ai", "path": "/v1/messages",
		"status_code": 200, "duration_ms": 12, "input_tokens": 3, "output_tokens": 2, "total_tokens": 5,
		"user_prompt": "PRIVATE-STRUCTURED-PROMPT", "ai_response": "PRIVATE-STRUCTURED-RESPONSE", "streaming": false,
		"verdict": "", "detection": "", "matched_rules": []string{}, "rule_outcomes": []smokeUsageRuleOutcome{},
		"policy_version": bundle.PolicyVersion, "bundle_version": bundle.BundleVersion,
		"policy_role": bundle.AssignedRole, "evidence_proof": bundle.EvidenceProof,
		"capture_protocol": "anthropic_messages", "capture_request_status": "parsed", "capture_response_status": "parsed",
	}
	setCurrentUsageApplication(t, payload, bundle, "claude.ai")
	return payload
}

func TestSmokeGatewayCurrentModelDenialLabelsMatchSignedRole(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	credentials := enrollSmokeDesktop(t, gateway, "smoke-new-app", "current-model", "1.2.3", "build-abc")
	for _, phase := range []string{"role-model-block", "role-model-monitor"} {
		t.Run(phase, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", strings.NewReader(string(mustSmokeJSON(t,
				smokePolicyPhaseRequest{AppID: credentials.AppID, DeviceID: credentials.DeviceID, Phase: phase}))))
			request.RemoteAddr = "127.0.0.1:41234"
			request.Header.Set("Authorization", "Bearer "+credentials.Token)
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("set model phase = %d %s", response.Code, response.Body.String())
			}
			_, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, true)
			payload := currentDesktopUsagePayload(t, credentials, bundle)
			payload["model"] = "claude-wcf-linux-denied"
			payload["detection"] = "Model denied: no applicable policy role allows this model"
			payload["verdict"] = "would_block"
			if phase == "role-model-block" {
				payload["status_code"], payload["verdict"] = http.StatusForbidden, "block"
				payload["capture_response_status"], payload["ai_response"] = "http_error", ""
			}
			if got := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", payload, credentials.Token); got.Code != http.StatusAccepted {
				t.Fatalf("current denial label = %d %s", got.Code, got.Body.String())
			}
			for _, change := range []struct{ field, value string }{
				{"model", "claude-wcf-linux-allowed"}, {"detection", "unverified denial"},
				{"policy_role", "forged-role"},
			} {
				original := payload[change.field]
				payload["request_id"] = uuid.NewString()
				payload[change.field] = change.value
				if got := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", payload, credentials.Token); got.Code != http.StatusUnprocessableEntity {
					t.Fatalf("forged %s = %d %s", change.field, got.Code, got.Body.String())
				}
				payload[change.field] = original
			}
		})
	}
}

func TestSmokePIIPhasesSignTheirGovernedAction(t *testing.T) {
	for phase, action := range map[string]string{"role-pii-block": "block", "role-pii-monitor": "monitor"} {
		bundle, err := newSmokePolicyBundlePhase("tenant-new", "pii-action", true, phase)
		if err != nil {
			t.Fatal(err)
		}
		outcome := smokeDesktopOutcomeFor(t, bundle, "R-EN-PII-001")
		if outcome.ConfiguredAction != action || outcome.EffectiveAction != action {
			t.Fatalf("%s did not sign its governed PII action: %+v", phase, outcome)
		}
	}
}

func TestSmokeGatewayCurrentRoleBudgetUsesIssuedLimits(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	credentials := enrollSmokeDesktop(t, gateway, "smoke-new-app", "current-quota", "1.2.3", "build-abc")
	_, _ = fetchSmokeDesktopBundle(t, gateway, credentials, true)
	for _, tc := range []struct {
		name, phase, reason, detection string
		status, rpm, tokens, retry     int
	}{
		{"RPM", "role-rpm", "role_rate_limit_exceeded", `Role "release-smoke" allows 1 AI generation request per minute; retry in 60 seconds`, 429, 1, 0, 60},
		{"daily tokens", "role-token-budget", "role_token_budget_exceeded", `Role "release-smoke" has 16 daily tokens remaining, but this request can use up to 128; reduce the request token limit or wait until 00:00 UTC`, 429, 0, 16, 0},
		{"quota unavailable", "role-rpm", "role_quota_unavailable", "Role quota state is unavailable; request denied to prevent a budget bypass", 503, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", strings.NewReader(string(mustSmokeJSON(t,
				smokePolicyPhaseRequest{AppID: credentials.AppID, DeviceID: credentials.DeviceID, Phase: tc.phase}))))
			request.RemoteAddr = "127.0.0.1:41234"
			request.Header.Set("Authorization", "Bearer "+credentials.Token)
			response := httptest.NewRecorder()
			gateway.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("set quota phase = %d %s", response.Code, response.Body.String())
			}
			_, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, true)
			makePayload := func() map[string]any {
				p := currentDesktopUsagePayload(t, credentials, bundle)
				p["status_code"], p["verdict"], p["detection"] = tc.status, "block", tc.detection
				p["capture_response_status"], p["ai_response"] = "http_error", ""
				p["role_budget"] = map[string]any{
					"role": bundle.AssignedRole, "reason_code": tc.reason,
					"requests_per_minute": tc.rpm, "tokens_per_day": tc.tokens, "retry_after_seconds": tc.retry,
				}
				return p
			}
			for name, mutate := range map[string]func(map[string]any, map[string]any){
				"role":      func(p, budget map[string]any) { budget["role"] = "forged-role" },
				"RPM":       func(p, budget map[string]any) { budget["requests_per_minute"] = tc.rpm + 1 },
				"tokens":    func(p, budget map[string]any) { budget["tokens_per_day"] = tc.tokens + 1 },
				"retry":     func(p, budget map[string]any) { budget["retry_after_seconds"] = tc.retry + 1 },
				"reason":    func(p, budget map[string]any) { budget["reason_code"] = "forged-reason" },
				"status":    func(p, budget map[string]any) { p["status_code"] = 200 },
				"detection": func(p, budget map[string]any) { p["detection"] = "forged-detection" },
				"target":    func(p, budget map[string]any) { p["path"] = "/v1/models" },
				"verdict":   func(p, budget map[string]any) { p["verdict"] = "observe" },
			} {
				t.Run(name, func(t *testing.T) {
					p := makePayload()
					mutate(p, p["role_budget"].(map[string]any))
					response := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", p, credentials.Token)
					if response.Code != http.StatusUnprocessableEntity {
						t.Fatalf("tampered budget = %d %s", response.Code, response.Body.String())
					}
				})
			}
			p := makePayload()
			response = smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", p, credentials.Token)
			if response.Code != http.StatusAccepted {
				t.Fatalf("current quota evidence = %d %s", response.Code, response.Body.String())
			}
			stored := gateway.usageEvents[len(gateway.usageEvents)-1]
			if stored.RequestID != p["request_id"] || stored.RoleBudget == nil || stored.RoleBudget.ReasonCode != tc.reason {
				t.Fatal("current quota evidence missing from Activity")
			}
		})
	}
	if len(gateway.usageEvents) != 3 {
		t.Fatal("rejected quota evidence appeared in Activity")
	}
}

func TestSmokeCurrentUsageRejectsDesktopOnlyEvidenceFromExtension(t *testing.T) {
	bundle, err := newSmokePolicyBundle("tenant-new", "extension-evidence")
	if err != nil {
		t.Fatal(err)
	}
	for name, event := range map[string]smokeUsageEvent{
		"quota": {Source: smokeExtensionUsageSource, RoleBudget: &smokeRoleBudgetEvidence{Role: bundle.AssignedRole}},
		"shadow": {
			Source: smokeExtensionUsageSource, ShadowAI: true, ShadowAIReason: "unregistered_ai_application",
			Provider: "Shadow AI", Host: "unlisted-ai.test", UserPrompt: "prompt",
			CaptureProtocol: "openai_chat_completions", CaptureRequestStatus: "parsed", CaptureResponseStatus: "missing",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateSmokeCurrentUsageFields(event, bundle); err == nil {
				t.Fatal("accepted desktop-only evidence from extension")
			}
		})
	}
}

// Guard the cross-component boundary that caused the original HTTP 400. This
// compares accepted wire keys, while the HTTP tests above exercise semantics.
func TestSmokeUsageWireFieldsMatchProductionDTO(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "../aifw-demo/fleet.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var dto *ast.StructType
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "handleClientUsage" {
			continue
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			spec, ok := node.(*ast.ValueSpec)
			if ok && len(spec.Names) == 1 && spec.Names[0].Name == "req" {
				dto, _ = spec.Type.(*ast.StructType)
			}
			return true
		})
	}
	if dto == nil {
		t.Fatal("production usage DTO not found")
	}
	productionKeys := make(map[string]bool)
	for _, field := range dto.Fields.List {
		if field.Tag == nil {
			t.Fatal("production usage DTO field has no JSON tag")
		}
		tag, err := strconv.Unquote(field.Tag.Value)
		if err != nil {
			t.Fatal(err)
		}
		productionKeys[strings.Split(reflect.StructTag(tag).Get("json"), ",")[0]] = true
	}
	fixtureType := reflect.TypeOf(smokeUsageEvent{})
	for i := 0; i < fixtureType.NumField(); i++ {
		key := strings.Split(fixtureType.Field(i).Tag.Get("json"), ",")[0]
		if !productionKeys[key] {
			t.Errorf("fixture-only usage field %q", key)
		}
		delete(productionKeys, key)
	}
	for key := range productionKeys {
		t.Errorf("fixture rejects current production usage field %q", key)
	}
}

func setCurrentUsageApplication(t *testing.T, payload map[string]any, bundle smokePolicyBundle, host string) {
	t.Helper()
	decision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, host)
	if err != nil {
		t.Fatal(err)
	}
	payload["host"] = host
	for _, key := range []string{"application_policy_version", "application_id", "application_intent", "application_disposition", "application_reason"} {
		delete(payload, key)
	}
	payload["verdict"] = ""
	payload["detection"] = ""
	payload["matched_rules"] = []string{}
	if decision.Disposition != applicationpolicy.DispositionAllow {
		payload["verdict"] = "observe"
		payload["detection"] = "application policy monitor"
		payload["matched_rules"] = []string{"application-policy"}
		payload["application_policy_version"] = bundle.ApplicationPolicy.Version
		payload["application_id"] = decision.ServiceID
		payload["application_intent"] = decision.Intent
		payload["application_disposition"] = decision.Disposition
		payload["application_reason"] = decision.ReasonCode
	}
}

func TestSmokeGatewayAcceptsCurrentProducerBaseline(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	credentials := enrollSmokeDesktop(t, gateway, "smoke-new-app", "current-producer", "1.2.3", "build-abc")
	_, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, true)
	payload := currentDesktopUsagePayload(t, credentials, bundle)
	response := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", payload, credentials.Token)
	if response.Code != http.StatusAccepted {
		t.Fatalf("current producer baseline = %d %s; want 202", response.Code, response.Body.String())
	}
	report := httptest.NewRecorder()
	gateway.ServeHTTP(report, httptest.NewRequest(http.MethodGet, "/report", nil))
	var result struct {
		UsageEvents []map[string]any `json:"usage_events"`
	}
	if err := json.NewDecoder(report.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if len(result.UsageEvents) != 1 || result.UsageEvents[0]["request_id"] != payload["request_id"] ||
		result.UsageEvents[0]["policy_role"] != bundle.AssignedRole || result.UsageEvents[0]["capture_protocol"] != "anthropic_messages" {
		t.Fatalf("current producer Activity missing or changed: %+v", result.UsageEvents)
	}
	if strings.Contains(report.Body.String(), "PRIVATE-") {
		t.Fatal("private content retained in Activity report")
	}
}

func TestSmokeGatewayCurrentUsageOptionalEvidenceAndPrivacy(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	credentials := enrollSmokeDesktop(t, gateway, "smoke-new-app", "current-optional", "1.2.3", "build-abc")
	_, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, true)
	for name, mutate := range map[string]func(map[string]any){
		"fallback bodies": func(p map[string]any) {
			p["user_prompt"], p["ai_response"] = "", ""
			p["capture_request_status"], p["capture_response_status"] = "missing", "missing"
			p["request_body"], p["response_body"] = "PRIVATE-RAW-REQUEST", "PRIVATE-RAW-RESPONSE"
			p["request_body_truncated"], p["response_body_truncated"] = true, true
		},
		"HTTP error fallback": func(p map[string]any) {
			p["ai_response"] = ""
			p["status_code"], p["capture_response_status"] = 502, "http_error"
			p["response_body"] = "PRIVATE-ERROR-RESPONSE"
		},
		"redaction": func(p map[string]any) {
			p["content_handling"], p["redaction_count"] = "redacted", 2
			p["redaction_categories"] = []string{"email"}
		},
		"estimated Gemini tokens": func(p map[string]any) {
			setCurrentUsageApplication(t, p, bundle, "gemini.google.com")
			p["provider"], p["model"], p["path"] = "Gemini", "gemini-2.5-flash", "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate"
			p["capture_protocol"], p["token_usage_estimated"] = "gemini_web", true
		},
		"unregistered shadow AI": func(p map[string]any) {
			setCurrentUsageApplication(t, p, bundle, "unlisted-ai.test")
			p["provider"], p["shadow_ai"], p["shadow_ai_reason"] = "Shadow AI", true, "unregistered_ai_application"
			p["capture_protocol"] = "openai_chat_completions"
		},
	} {
		t.Run(name, func(t *testing.T) {
			payload := currentDesktopUsagePayload(t, credentials, bundle)
			mutate(payload)
			response := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", payload, credentials.Token)
			if response.Code != http.StatusAccepted {
				t.Fatalf("valid current evidence = %d %s", response.Code, response.Body.String())
			}
			stored := gateway.usageEvents[len(gateway.usageEvents)-1]
			if stored.RequestID != payload["request_id"] || stored.UserPrompt != "" || stored.AIResponse != "" || stored.RequestBody != "" || stored.ResponseBody != "" {
				t.Fatal("Activity lost request identity or retained private content")
			}
		})
	}
	report := httptest.NewRecorder()
	gateway.ServeHTTP(report, httptest.NewRequest(http.MethodGet, "/report", nil))
	if len(gateway.usageEvents) != 5 || strings.Contains(report.Body.String(), "PRIVATE-") {
		t.Fatal("Activity count changed or report contains private content")
	}
}

func TestSmokeGatewayRejectsTamperedCurrentUsage(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	credentials := enrollSmokeDesktop(t, gateway, "smoke-new-app", "current-tamper", "1.2.3", "build-abc")
	_, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, true)
	for name, mutate := range map[string]func(map[string]any){
		"signed role":     func(p map[string]any) { p["policy_role"] = "forged-role" },
		"bundle identity": func(p map[string]any) { p["bundle_version"] = "pb_forged" },
		"proof signature": func(p map[string]any) {
			proof := *bundle.EvidenceProof
			proof.Signature = "forged"
			p["evidence_proof"] = proof
		},
		"application identity":              func(p map[string]any) { p["application_id"] = "forged-service" },
		"capture incomplete":                func(p map[string]any) { delete(p, "capture_request_status") },
		"capture protocol syntax":           func(p map[string]any) { p["capture_protocol"] = "anthropic/messages" },
		"capture protocol too long":         func(p map[string]any) { p["capture_protocol"] = strings.Repeat("a", 65) },
		"capture response state":            func(p map[string]any) { p["capture_response_status"] = "unknown" },
		"raw body with structured prompt":   func(p map[string]any) { p["request_body"] = "PRIVATE-FORGED" },
		"raw body with structured response": func(p map[string]any) { p["response_body"] = "PRIVATE-FORGED" },
		"request truncation without body":   func(p map[string]any) { p["request_body_truncated"] = true },
		"response truncation without body":  func(p map[string]any) { p["response_body_truncated"] = true },
		"raw body too long": func(p map[string]any) {
			p["user_prompt"], p["capture_request_status"] = "", "missing"
			p["request_body"] = strings.Repeat("ع", 8193)
		},
		"redaction state":            func(p map[string]any) { p["content_handling"] = "cleartext" },
		"redaction zero count":       func(p map[string]any) { p["content_handling"] = "redacted" },
		"redaction without handling": func(p map[string]any) { p["redaction_count"] = 1 },
		"redaction count bounds":     func(p map[string]any) { p["content_handling"], p["redaction_count"] = "redacted", 10001 },
		"redaction category bounds": func(p map[string]any) {
			p["content_handling"], p["redaction_count"] = "redacted", 1
			p["redaction_categories"] = []string{strings.Repeat("x", 65)}
		},
		"estimated non Gemini tokens": func(p map[string]any) { p["token_usage_estimated"] = true },
		"estimated zero tokens": func(p map[string]any) {
			p["capture_protocol"], p["token_usage_estimated"] = "gemini_web", true
			p["input_tokens"], p["output_tokens"], p["total_tokens"] = 0, 0, 0
		},
		"shadow without classification":        func(p map[string]any) { p["provider"] = "Shadow AI" },
		"shadow reason without classification": func(p map[string]any) { p["shadow_ai_reason"] = "unregistered_ai_application" },
		"shadow registered application": func(p map[string]any) {
			p["shadow_ai"], p["shadow_ai_reason"], p["provider"] = true, "unregistered_ai_application", "Shadow AI"
			p["application_id"] = ""
		},
		"quota without signed limits": func(p map[string]any) {
			p["role_budget"] = map[string]any{"role": bundle.AssignedRole, "reason_code": "role_rate_limit_exceeded", "requests_per_minute": 1, "retry_after_seconds": 60}
		},
	} {
		t.Run(name, func(t *testing.T) {
			payload := currentDesktopUsagePayload(t, credentials, bundle)
			mutate(payload)
			response := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", payload, credentials.Token)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("tampered evidence = %d %s; want 422", response.Code, response.Body.String())
			}
		})
	}
	for name, mutate := range map[string]func(map[string]any){
		"unknown field":               func(p map[string]any) { p["future_field"] = true },
		"unknown nested budget field": func(p map[string]any) { p["role_budget"] = map[string]any{"future_field": true} },
		"wrong field type":            func(p map[string]any) { p["redaction_count"] = "two" },
	} {
		t.Run(name, func(t *testing.T) {
			payload := currentDesktopUsagePayload(t, credentials, bundle)
			mutate(payload)
			response := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", payload, credentials.Token)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("invalid JSON contract = %d %s; want 400", response.Code, response.Body.String())
			}
		})
	}
	if response := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", currentDesktopUsagePayload(t, credentials, bundle), "wrong-token"); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated current payload = %d", response.Code)
	}
	if len(gateway.usageEvents) != 0 {
		t.Fatal("rejected usage appeared in Activity")
	}
}
