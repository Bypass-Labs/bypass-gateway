package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestOnboardingPolicyLocalesAreCompleteAndBounded(t *testing.T) {
	english := reflect.ValueOf(onboardingPolicyLocaleFor("en"))
	for _, lang := range []string{"ru", "es", "ar"} {
		got, err := normalizeOnboardingPolicyLang("  " + strings.ToUpper(lang) + "  ")
		if err != nil || got != lang {
			t.Fatalf("locale %s normalized=%q err=%v", lang, got, err)
		}
		translated := reflect.ValueOf(onboardingPolicyLocaleFor(lang))
		for i := 0; i < translated.NumField(); i++ {
			text := translated.Field(i).String()
			if text == "" || text == english.Field(i).String() {
				t.Errorf("%s.%s is untranslated", lang, translated.Type().Field(i).Name)
			}
		}
	}
	for _, lang := range []string{"fr", "es-MX", "ar-SA", "../ar"} {
		if _, err := normalizeOnboardingPolicyLang(lang); err == nil {
			t.Errorf("unsupported locale %q accepted", lang)
		}
	}
}

func TestLocalizedOnboardingDraftsPreserveScopeAndRequireReview(t *testing.T) {
	cases := []struct{ language, instruction, fragment, nameMarker string }{
		{"es", "Bloquea secretos en ChatGPT para Finanzas", `selected_rules := {"secrets"}`, "datos"},
		{"ar", "احظر الأسرار في ChatGPT لفريق المالية", `selected_rules := {"secrets"}`, "البيانات"},
		{"es", "Limita la IA al horario laboral de 9-17", "hour >= 9", "horario"},
		{"ar", "اقصر استخدام الذكاء الاصطناعي على ساعات العمل 9-17", "hour >= 9", "العمل"},
		{"es", "Bloquea información relevante no pública", `selected_rules := {"mnpi"}`, "pública"},
		{"ar", "احظر المعلومات الجوهرية غير العامة", `selected_rules := {"mnpi"}`, "العامة"},
	}
	for _, tc := range cases {
		t.Run(tc.language+"/"+tc.nameMarker, func(t *testing.T) {
			bindings := []onboardingPolicyBindingDraft{{ID: "finance", Name: "Finance"}}
			draft, assumptions, _ := deterministicOnboardingPolicyDraft(tc.instruction, tc.language, bindings)
			if !draft.Validation.Valid || !strings.Contains(draft.Rego, tc.fragment) || !strings.Contains(strings.ToLower(draft.Name), tc.nameMarker) {
				t.Fatalf("localized draft=%+v", draft)
			}
			if !reflect.DeepEqual(draft.Bindings, []string{"finance"}) || draft.Method != "ai" {
				t.Fatalf("scope or wire contract changed: %+v", draft)
			}
			if strings.Contains(tc.instruction, "ChatGPT") && !strings.Contains(draft.Rego, `input.app == "chatgpt"`) {
				t.Fatal("named service binding was lost")
			}
			for _, text := range append(assumptions, draft.Description) {
				if strings.HasPrefix(text, "The draft") || strings.HasPrefix(text, "This draft") || strings.HasPrefix(text, "Draft suggestion") {
					t.Fatalf("English fallback leaked: %q", text)
				}
			}
		})
	}
}

func TestOnboardingPolicyRemoteLanguageChecksConservativelyRejectMismatch(t *testing.T) {
	spanish := []string{"Borrador de protección de datos", "Esta política bloquea las solicitudes con datos sensibles para su revisión antes de la publicación."}
	arabic := []string{"مسودة حماية البيانات", "تحظر هذه السياسة الطلبات التي تحتوي على بيانات حساسة بعد المراجعة والنشر."}
	english := []string{"Draft data guard", "This policy blocks sensitive requests for review before publication."}
	russian := []string{"Черновик защиты данных", "Этот черновик требует проверки перед публикацией."}
	for language, good := range map[string][]string{"en": english, "ru": russian, "es": spanish, "ar": arabic} {
		if !onboardingPolicyRemoteTextMatchesLanguage(language, good) {
			t.Errorf("valid %s prose rejected", language)
		}
		for other, wrong := range map[string][]string{"en": english, "ru": russian, "es": spanish, "ar": arabic} {
			if other != language && !(language == "en" && other == "es" || language == "es" && other == "en") && onboardingPolicyRemoteTextMatchesLanguage(language, wrong) {
				t.Errorf("%s accepted %s prose", language, other)
			}
		}
		// English and Spanish share a script. Do not reject valid technical
		// prose using language guesses or product/identifier vocabulary.
		if onboardingPolicyRemoteTextMatchesLanguage(language, []string{"1234"}) {
			t.Errorf("%s accepted no prose", language)
		}
	}
}

func TestOnboardingPolicySuggestSpanishAndArabicFallbackIsLocalized(t *testing.T) {
	for _, tc := range []struct{ language, instruction, marker string }{
		{"es", "Bloquea secretos en ChatGPT", "borrador"},
		{"ar", "احظر الأسرار في ChatGPT", "مسودة"},
	} {
		t.Run(tc.language, func(t *testing.T) {
			s, pendingToken := newOnboardingAPITestServer(t)
			body, err := json.Marshal(map[string]any{"lang": tc.language, "instruction": tc.instruction, "bindings": []any{}})
			if err != nil {
				t.Fatal(err)
			}
			res, payload := callOnboardingHandler(t, s.handleOnboardingPolicySuggest, http.MethodPost, "/api/onboarding/policy-suggest", pendingToken, string(body), "")
			if res.Code != http.StatusOK || payload["status"] != "draft_only" || !strings.Contains(strings.ToLower(payload["notice"].(string)), tc.marker) {
				t.Fatalf("localized fallback status=%d body=%s", res.Code, res.Body.String())
			}
			draft := payload["draft"].(map[string]any)
			if validation := draft["validation"].(map[string]any); validation["valid"] != true {
				t.Fatalf("fallback validation=%+v", validation)
			}
			if !strings.Contains(draft["rego"].(string), `input.app == "chatgpt"`) {
				t.Fatal("localized fallback lost service scope")
			}
		})
	}
}
