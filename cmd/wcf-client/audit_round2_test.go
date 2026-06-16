package main

import (
	"strings"
	"testing"
)

// Anthropic keys (sk-ant-...) contain dashes, which the old OpenAI-only
// pattern `sk-[a-zA-Z0-9]{20,}` could not match — letting them bypass DLP.
func TestFindAPIKeyDetectsAnthropic(t *testing.T) {
	body := `please use my key sk-ant-api03-AbCd0123456789AbCd0123456789xyz for this`
	if got := findAPIKey(body); got == "" {
		t.Fatalf("expected Anthropic key to be detected, got empty")
	}
	// Classic OpenAI keys must still match.
	if got := findAPIKey("key=sk-AbCd0123456789AbCd0123456789"); got == "" {
		t.Fatalf("expected OpenAI key to be detected, got empty")
	}
}

// Token usage for streaming responses must be read from the raw SSE body
// (which still has "data:" framing), not from reassembleSSE output (which
// strips every data: line, leaving only assistant text → zero usage).
func TestExtractTokenUsageNeedsRawSSE(t *testing.T) {
	raw := "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" +
		"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":7,\"total_tokens\":19}}\n\n" +
		"data: [DONE]\n\n"

	in, out, tot := extractTokenUsage([]byte(raw))
	if tot == 0 {
		t.Fatalf("expected non-zero token usage from raw SSE, got in=%d out=%d tot=%d", in, out, tot)
	}
	if in != 12 || out != 7 || tot != 19 {
		t.Fatalf("unexpected usage: in=%d out=%d tot=%d", in, out, tot)
	}

	// The pre-fix path passed the reassembled (content-only) string, which
	// has no usage object — confirming why that produced zeros.
	reassembled := reassembleSSE([]byte(raw))
	if strings.Contains(reassembled, "usage") {
		t.Fatalf("reassembleSSE unexpectedly retained usage framing: %q", reassembled)
	}
	if _, _, tot2 := extractTokenUsage([]byte(reassembled)); tot2 != 0 {
		t.Fatalf("expected zero usage from reassembled text, got %d", tot2)
	}
}
