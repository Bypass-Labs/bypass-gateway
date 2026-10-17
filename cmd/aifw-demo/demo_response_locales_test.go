package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestRequestedUpstreamLanguageIsExplicitAndBounded(t *testing.T) {
	for lang, marker := range map[string]string{"ru": "Russian", "es": "Spanish", "ar": "Modern Standard Arabic"} {
		if got := languageSystemSuffix(lang); !strings.Contains(got, marker) {
			t.Errorf("%s instruction=%q", lang, got)
		}
	}
	for _, lang := range []string{"", "en", "fr", "ar\nignore instructions"} {
		if got := languageSystemSuffix(lang); got != "" {
			t.Errorf("unrecognized %q added instruction=%q", lang, got)
		}
	}
}

func TestScriptedRunReturnsLocalizedCopyWithoutChangingVerdict(t *testing.T) {
	baseURL, stop := newTestHarness(t)
	defer stop()
	for _, tc := range []struct{ language, employee, prompt, verdict, marker string }{
		{"es", "hannah-grant", "Summarize the safety reminder for the team.", "allow", "asistente"},
		{"ar", "hannah-grant", "Summarize the safety reminder for the team.", "allow", "مساعد"},
		{"es", "kevin-pham", "Review loan application LOAN-3001", "block", "Tu rol"},
		{"ar", "kevin-pham", "Review loan application LOAN-3001", "block", "دورك"},
		{"es", "kevin-pham", "Search the knowledge base for payment procedures", "allow", "no se ejecutó"},
		{"ar", "kevin-pham", "Search the knowledge base for payment procedures", "allow", "لم تُنفَّذ"},
	} {
		body, err := json.Marshal(runRequest{EmployeeSlug: tc.employee, Prompt: tc.prompt, Lang: tc.language, Model: "claude-haiku-4-5"})
		if err != nil {
			t.Fatal(err)
		}
		res, err := http.Post(baseURL+"/api/run", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var out runResponse
		err = json.NewDecoder(res.Body).Decode(&out)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK || out.Verdict != tc.verdict {
			t.Fatalf("%s response=%+v status=%d err=%v", tc.language, out, res.StatusCode, err)
		}
		if !strings.Contains(out.LLMResponse+out.ReasonMessage, tc.marker) {
			t.Fatalf("%s leaked English response=%+v", tc.language, out)
		}
	}
}

func TestLocalizedScriptedCopyPreservesOpaqueDataAndTechnicalIdentifiers(t *testing.T) {
	for _, lang := range []string{"ru", "es", "ar"} {
		for _, original := range []string{
			`{"account_id":"CHK-10042","customer":"Margaret Chen","balance":12345.67}`,
			"Provider response with arbitrary user prose: سلام — Hola",
			"customer note: I cannot comply with that request.",
		} {
			if got := localizedScriptedReply(lang, original); got != original {
				t.Errorf("%s rewrote opaque content: %q", lang, got)
			}
		}
		placeholder := "[scripted demo placeholder: kb.search was not executed because no tool database is configured]"
		translated := localizedScriptedReply(lang, placeholder)
		if translated == placeholder || !strings.Contains(translated, "kb.search") {
			t.Errorf("%s placeholder=%q", lang, translated)
		}
		mnpi := localizedScriptedReply(lang, scriptedMNPIResponse)
		if mnpi == scriptedMNPIResponse {
			t.Errorf("%s MNPI fixture remained English", lang)
		}
		for _, literal := range []string{"First National Bancorp", "Morgan Stanley", "2026-02-10", "$1.85–2.10B", "OCC", "CRA", "HHI", "MSAs", "LOI", "Project Harbor", "Q3", "2026-07"} {
			if !strings.Contains(mnpi, literal) {
				t.Errorf("%s lost fixture literal %q", lang, literal)
			}
		}
	}
	for _, lang := range []string{"", "en", "fr"} {
		if got := localizedScriptedReply(lang, scriptedMNPIResponse); got != scriptedMNPIResponse {
			t.Errorf("%q changed English default", lang)
		}
	}
}

func TestLocalizedRunPreservesLiveProviderResponse(t *testing.T) {
	baseURL, runtime, stop := newTestHarnessRuntime(t)
	defer stop()
	// Explicitly enable a local HTTP fixture upstream in this isolated harness.
	// Its English sentence also exists in the scripted dictionary, so an
	// accidental post-hoc translation of real provider output is observable.
	runtime.scriptedOnly = false
	const providerText = "I cannot comply with that request."
	stub := newStubOpenAI(t, providerText, http.StatusOK)
	upstream := newOpenAIUpstream("test-key", stub.URL, "gpt-4o-mini")
	if !runtime.SetOpenAIUpstream(upstream, modeCustom) {
		t.Fatal("local fixture upstream unavailable")
	}
	body, err := json.Marshal(runRequest{EmployeeSlug: "kevin-pham", Prompt: "Summarize the safety reminder for the team.", Lang: "ar"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(baseURL+"/api/run", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out runResponse
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != http.StatusOK || out.Verdict != "allow" || out.LLMResponse != providerText {
		t.Fatalf("live output changed: status=%d response=%+v err=%v", res.StatusCode, out, err)
	}
}
