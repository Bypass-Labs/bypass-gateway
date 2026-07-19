package main

import "testing"

// A custom rule set to monitor the api_key data type must catch bare provider
// keys pasted into a prompt, not only "api_key: <value>" assignment forms.
// Regression for the narrow policyAPIKeyPattern that missed sk-proj-, Stripe,
// AWS, and GitHub keys.
func TestPolicyAPIKeyPatternCoversProviderFormats(t *testing.T) {
	match := []struct{ name, sample string }{
		{"assignment", "api_key: sometotallysecretvalue12345"},
		{"secret_assignment", "secret = abcdef0123456789abcdef"},
		{"openai", "My key is sk-A1b2C3d4E5f6G7h8I9j0K1L2M3N4 thanks"},
		{"openai_project", "key sk-proj-A1b2C3d4E5f6G7h8I9j0K1L2 thx"},
		{"anthropic", "Key sk-ant-api03-AbCdEf12345678901234 xx"},
		{"stripe_live", "Stripe sk_live_51H8xY2eZvKfl0abcdEFGH1234 here"},
		{"stripe_test", "pk_test_abcdefghij0123456789 used"},
		{"aws", "AWS AKIAIOSFODNN7EXAMPLE creds"},
		{"github", "token ghp_abcdef1234567890ABCDEF1234567890abcd here"},
		{"github_pat", "github_pat_11ABCDE0123456789abcdef pushed"},
		{"gitlab", "glpat-abcdef12345_ABCDEFxyz here"},
		{"google", "AIzaSyA1234567890abcdefghijklmnopqrstuv key"},
		{"slack", "xoxb-1234567890-abcdefGHIJ token"},
	}
	for _, tc := range match {
		if !policyAPIKeyPattern.MatchString(tc.sample) {
			t.Errorf("%s: expected api_key match for %q", tc.name, tc.sample)
		}
	}
	noMatch := []struct{ name, sample string }{
		{"weather", "What is the weather in Paris today?"},
		{"report", "Please summarize the quarterly report for the finance team."},
		{"words", "skateboarding is fun and tokens of appreciation matter"},
	}
	for _, tc := range noMatch {
		if policyAPIKeyPattern.MatchString(tc.sample) {
			t.Errorf("%s: unexpected api_key match for %q", tc.name, tc.sample)
		}
	}
}
