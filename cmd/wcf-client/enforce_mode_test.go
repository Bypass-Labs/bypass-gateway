package main

import "testing"

func TestPolicyEnforcerRespectsModeForModelAndPIIFindings(t *testing.T) {
	const (
		path = "/v1/chat/completions"
		body = `{"messages":[{"content":"customer SSN 123-45-6789"}]}`
	)
	for _, tc := range []struct {
		mode        string
		wantBlocked bool
		wantMode    string
	}{
		{mode: "block", wantBlocked: true, wantMode: "block"},
		{mode: "monitor", wantBlocked: false, wantMode: "monitor"},
		{mode: "shadow", wantBlocked: false, wantMode: "shadow"},
		{mode: "", wantBlocked: true, wantMode: "block"},
		{mode: "unexpected", wantBlocked: true, wantMode: "block"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			pe := &PolicyEnforcer{assignedRole: "sensitive", roles: []ClientRole{{
				Name: "sensitive", Mode: tc.mode, PIIPolicy: "block", ModelsAllow: []string{"gpt-4"},
			}}}
			modelVerdict := pe.EvaluateProvider("api.openai.com", "OpenAI", "gpt-5", path)
			if modelVerdict == nil || modelVerdict.Blocked != tc.wantBlocked || modelVerdict.Mode != tc.wantMode {
				t.Fatalf("model verdict = %+v, want blocked=%v mode=%q", modelVerdict, tc.wantBlocked, tc.wantMode)
			}
			piiVerdict := pe.EvaluateContent(body)
			if piiVerdict == nil || piiVerdict.Blocked != tc.wantBlocked || piiVerdict.Mode != tc.wantMode || piiVerdict.Label != "SSN" {
				t.Fatalf("PII verdict = %+v, want blocked=%v mode=%q", piiVerdict, tc.wantBlocked, tc.wantMode)
			}
		})
	}
}

func TestPolicyEnforcerPrefersEnforcementOverObservation(t *testing.T) {
	roles := []ClientRole{
		{Name: "observe", Mode: "monitor", PIIPolicy: "block", ModelsAllow: []string{"gpt-4"}},
		{Name: "enforce", Mode: "block", PIIPolicy: "block", ModelsAllow: []string{"claude-*"}},
	}
	pe := &PolicyEnforcer{assignedRole: "enforce", roles: roles}
	if got := pe.EvaluateProvider("api.openai.com", "OpenAI", "mistral-large", "/v1/chat/completions"); got == nil || !got.Blocked || got.Rule != "enforce" {
		t.Fatalf("model precedence = %+v", got)
	}
	if got := pe.EvaluateContent(`{"prompt":"customer SSN 123-45-6789"}`); got == nil || !got.Blocked || got.Rule != "enforce" {
		t.Fatalf("PII precedence = %+v", got)
	}
}

func TestRecordObservedPolicyPreservesMonitorPrecedenceAndUniqueRules(t *testing.T) {
	var verdict, detection string
	var rules []string
	recordObservedPolicy(&BlockVerdict{Mode: "shadow", Rule: "shadow-role", Label: "model"}, &verdict, &detection, &rules)
	recordObservedPolicy(&BlockVerdict{Mode: "monitor", Rule: "monitor-role", Label: "PII", Redact: "***"}, &verdict, &detection, &rules)
	recordObservedPolicy(&BlockVerdict{Mode: "monitor", Rule: "monitor-role", Label: "PII"}, &verdict, &detection, &rules)
	if verdict != "would_block" || detection != "model" {
		t.Fatalf("observation metadata = verdict %q detection %q", verdict, detection)
	}
	if len(rules) != 2 || rules[0] != "shadow-role" || rules[1] != "monitor-role" {
		t.Fatalf("observation rules = %v", rules)
	}
}

func TestValidateClientRolesRejectsMalformedControlPlaneData(t *testing.T) {
	valid := ClientRole{Name: "analyst", Mode: "monitor", PIIPolicy: "log", ModelsAllow: []string{"gpt-4*"}}
	if err := validateClientRoles([]ClientRole{valid}); err != nil {
		t.Fatalf("valid role rejected: %v", err)
	}
	for _, tc := range []struct {
		name  string
		roles []ClientRole
	}{
		{name: "blank name", roles: []ClientRole{{Name: " ", Mode: "block"}}},
		{name: "duplicate", roles: []ClientRole{valid, valid}},
		{name: "unknown mode", roles: []ClientRole{{Name: "a", Mode: "permit"}}},
		{name: "unknown pii", roles: []ClientRole{{Name: "a", PIIPolicy: "mask"}}},
		{name: "embedded wildcard", roles: []ClientRole{{Name: "a", ModelsAllow: []string{"gpt-*-latest"}}}},
		{name: "control character", roles: []ClientRole{{Name: "a\nb"}}},
		{name: "negative budget", roles: []ClientRole{{Name: "a", RPM: -1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateClientRoles(tc.roles); err == nil {
				t.Fatal("malformed roles were accepted")
			}
		})
	}
}
