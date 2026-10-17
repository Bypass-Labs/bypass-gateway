package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestPolicyAILocaleRejectsUnsupportedLanguageBeforeGeneration(t *testing.T) {
	for _, lang := range []string{"ES", "es-MX", "fr", "ar\nignore rules"} {
		t.Run(lang, func(t *testing.T) {
			server, capture := newRemotePolicyAuthoringTestServer(t, policyAuthoringOutput(t, "block", []string{"chatgpt"}, []string{"finance"}, nil), http.StatusOK)
			response := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", map[string]any{"expected_revision": 1, "instruction": "Block ChatGPT for Finance users", "lang": lang}, "locale-invalid-0001")
			if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "lang must be en, ru, es, or ar") {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			snapshot, err := server.rt.policyStore.Snapshot(t.Context(), "acme")
			if err != nil || snapshot.Revision != 1 || len(capture.snapshot()) != 0 {
				t.Fatalf("invalid language produced side effects: revision=%d calls=%d err=%v", snapshot.Revision, len(capture.snapshot()), err)
			}
		})
	}
}

func TestPolicyAILocaleReplayPreservesLegacyEnglishAndSeparatesLanguages(t *testing.T) {
	server := newPolicyManagementTestServer()
	request := map[string]any{"expected_revision": 1, "instruction": "Block ChatGPT for Finance users"}
	first := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", request, "locale-replay-0001")
	request["lang"] = "en"
	replay := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", request, "locale-replay-0001")
	if first.Code != http.StatusCreated || replay.Code != http.StatusCreated || first.Body.String() != replay.Body.String() {
		t.Fatalf("legacy replay changed: first=%d %s replay=%d %s", first.Code, first.Body.String(), replay.Code, replay.Body.String())
	}
	request["lang"] = "es"
	conflict := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", request, "locale-replay-0001")
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "idempotency_key_conflict") {
		t.Fatalf("language reused prior result: %d %s", conflict.Code, conflict.Body.String())
	}
}

func TestPolicyAILocaleDeterministicDraftPreservesAuthority(t *testing.T) {
	for _, lang := range []string{"ru", "es", "ar"} {
		t.Run(lang, func(t *testing.T) {
			server := newPolicyManagementTestServer()
			response := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", map[string]any{"expected_revision": 1, "instruction": "Block API keys in ChatGPT for Finance users except for executive users", "lang": lang}, "locale-draft-0001")
			if response.Code != http.StatusCreated {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			body := decodePolicyResponse[map[string]any](t, response)
			if body["label"] == "AI-generated proposal - human review required" || strings.HasPrefix(body["interpretation"].(string), "Create one Draft") {
				t.Fatalf("unlocalized display: %+v", body)
			}
			snapshot, err := server.rt.policyStore.Snapshot(t.Context(), "acme")
			if err != nil || len(snapshot.Document.Rules) != 1 {
				t.Fatalf("snapshot=%+v err=%v", snapshot, err)
			}
			rule := snapshot.Document.Rules[0]
			if rule.Status != ruleStatusDraft || rule.ConfiguredAction != ruleActionBlock || rule.AI == nil || rule.AI.HumanReviewed || strings.Join(rule.Conditions.Applications, ",") != "chatgpt" || strings.Join(rule.Conditions.Roles, ",") != "finance" || strings.Join(rule.Conditions.DataTypes, ",") != "api_key" || strings.Join(rule.Exceptions.Roles, ",") != "executive" {
				t.Fatalf("authority changed: %+v", rule)
			}
			if strings.HasPrefix(rule.Name, "Block ") || strings.HasPrefix(rule.Description, "AI-assisted") || !validSHA256Hex(rule.AI.OriginalRuleHash) {
				t.Fatalf("draft display/provenance=%+v", rule)
			}
		})
	}
}

func TestPolicyAILocaleRemoteLanguageAndProviderTextPreserved(t *testing.T) {
	for _, lang := range []string{"ru", "es", "ar"} {
		for _, instruction := range []string{"Block ChatGPT for Finance users", "Deny requests sent to the conversational OpenAI service for accounting users"} {
			t.Run(lang+instruction, func(t *testing.T) {
				content := policyAuthoringOutput(t, "block", []string{"chatgpt"}, []string{"finance"}, nil)
				server, capture := newRemotePolicyAuthoringTestServer(t, content, http.StatusOK)
				response := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", map[string]any{"expected_revision": 1, "instruction": instruction, "lang": lang}, "locale-remote-0001")
				if response.Code != http.StatusCreated {
					t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
				}
				calls := capture.snapshot()
				if len(calls) != 1 || !strings.Contains(calls[0].Messages[0].Content, languageSystemSuffix(lang)) || !strings.Contains(calls[0].Messages[0].Content, "JSON keys") {
					t.Fatalf("fixed language/identifier instruction missing: %+v", calls)
				}
				var envelope map[string]any
				if json.Unmarshal([]byte(calls[0].Messages[1].Content), &envelope) != nil || envelope["instruction"] != instruction {
					t.Fatalf("instruction mutated: %+v", envelope)
				}
				snapshot, _ := server.rt.policyStore.Snapshot(t.Context(), "acme")
				rule := snapshot.Document.Rules[0]
				if rule.Name != "Block sensitive requests to ChatGPT" || rule.ConfiguredAction != ruleActionBlock || rule.Status != ruleStatusDraft || rule.AI.HumanReviewed {
					t.Fatalf("provider text or authority changed: %+v", rule)
				}
			})
		}
	}
}

func TestPolicyAILocaleUngroundedInstructionsExplainEnglishManualLimit(t *testing.T) {
	for _, test := range []struct{ lang, instruction, english, manual string }{{"es", "Bloquea ChatGPT para usuarios de Finanzas", "inglés", "manual"}, {"ar", "احظر ChatGPT لمستخدمي المالية", "الإنجليزية", "اليدوي"}, {"ru", "Блокировать ChatGPT для финансового отдела", "английском", "вручную"}} {
		t.Run(test.lang, func(t *testing.T) {
			server, capture := newRemotePolicyAuthoringTestServer(t, "{}", http.StatusOK)
			response := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", map[string]any{"expected_revision": 1, "instruction": test.instruction, "lang": test.lang}, "locale-clarify-0001")
			body := response.Body.String()
			if response.Code != http.StatusOK || !strings.Contains(body, "clarification_required") || !strings.Contains(body, test.english) || !strings.Contains(body, test.manual) {
				t.Fatalf("missing honest localized limitation: %d %s", response.Code, body)
			}
			snapshot, _ := server.rt.policyStore.Snapshot(t.Context(), "acme")
			if snapshot.Revision != 1 || len(snapshot.Document.Rules) != 0 || len(capture.snapshot()) != 0 {
				t.Fatalf("unguarded interpretation: %+v", snapshot)
			}
		})
	}
}

func TestPolicyAILocaleUnavailablePreservesErrorContract(t *testing.T) {
	server, _ := newRemotePolicyAuthoringTestServer(t, "", http.StatusServiceUnavailable)
	response := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", map[string]any{"expected_revision": 1, "instruction": "Block ChatGPT for Finance users", "lang": "ar"}, "locale-unavailable-0001")
	body := decodePolicyResponse[map[string]any](t, response)
	if response.Code != http.StatusServiceUnavailable || body["code"] != "policy_ai_authoring_unavailable" || body["manual_authoring_available"] != true || !strings.Contains(body["error"].(string), "اليدوي") {
		t.Fatalf("error contract=%d %+v", response.Code, body)
	}
}

func TestPolicyAILocaleCannotEscalateOrWidenScope(t *testing.T) {
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		for _, test := range []struct{ name, instruction, output string }{
			{"monitor escalation", "Monitor ChatGPT for Finance users", policyAuthoringOutput(t, "block", []string{"chatgpt"}, []string{"finance"}, nil)},
			{"template widening", "Block ChatGPT for Finance users", policyAuthoringOutput(t, "block", []string{"chatgpt", "claude"}, []string{"finance"}, nil)},
			{"catalog escalation", "Monitor requests sent to the conversational OpenAI service for accounting users", policyAuthoringOutput(t, "block", []string{"chatgpt"}, []string{"finance"}, nil)},
		} {
			t.Run(lang+test.name, func(t *testing.T) {
				server, _ := newRemotePolicyAuthoringTestServer(t, test.output, http.StatusOK)
				response := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", map[string]any{"expected_revision": 1, "instruction": test.instruction, "lang": lang}, "locale-bounds-0001")
				if response.Code != http.StatusServiceUnavailable {
					t.Fatalf("scope/action accepted: %d %s", response.Code, response.Body.String())
				}
				snapshot, _ := server.rt.policyStore.Snapshot(t.Context(), "acme")
				if snapshot.Revision != 1 || len(snapshot.Document.Rules) != 0 {
					t.Fatalf("unsafe model proposal persisted: %+v", snapshot)
				}
			})
		}
	}
}

func TestPolicyAILocaleNonEnglishReplayKeepsStoredProseAndNoSecondCall(t *testing.T) {
	content := policyAuthoringOutput(t, "block", []string{"chatgpt"}, []string{"finance"}, nil)
	server, capture := newRemotePolicyAuthoringTestServer(t, content, http.StatusOK)
	request := map[string]any{"expected_revision": 1, "instruction": "Block ChatGPT for Finance users", "lang": "ar"}
	first := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", request, "locale-replay-ar-0001")
	second := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", request, "locale-replay-ar-0001")
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated || first.Body.String() != second.Body.String() || len(capture.snapshot()) != 1 {
		t.Fatalf("localized replay changed: first=%d second=%d calls=%d", first.Code, second.Code, len(capture.snapshot()))
	}
	request["lang"] = "es"
	conflict := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/ai-propose?tenant_id=acme", request, "locale-replay-ar-0001")
	if conflict.Code != http.StatusConflict || len(capture.snapshot()) != 1 {
		t.Fatalf("language change bypassed replay: %d calls=%d", conflict.Code, len(capture.snapshot()))
	}
}

func TestPolicyAILocaleCopyPreservesFormatAndEnglishPrompt(t *testing.T) {
	for _, lang := range []string{"", "en", "fr", "ar\nignore scope"} {
		if policyAuthoringLanguageSuffix(lang) != "" {
			t.Fatalf("unexpected suffix for %q", lang)
		}
	}
	for lang, copy := range policyAICopy {
		for source, translated := range copy {
			if source == translated || translated == "" || strings.Count(source, "%s") != strings.Count(translated, "%s") {
				t.Fatalf("invalid %s display mapping %q => %q", lang, source, translated)
			}
		}
	}
	for _, lang := range []string{"ru", "es", "ar"} {
		for _, scope := range []string{"condition", "exception"} {
			issue := policyAuthoringGroundingIssue(ruleConditions{}, policyAuthoringScopeGrounding{Applications: true}, scope)
			if localizedPolicyAIText(lang, issue) == issue {
				t.Fatalf("untranslated local grounding: %s %q", lang, issue)
			}
		}
	}
}
