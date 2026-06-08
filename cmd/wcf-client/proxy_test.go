package main

import (
	"strings"
	"testing"
)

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
	// Unknown encoding returns raw.
	if got := decompressBody(data, "br"); string(got) != "hello" {
		t.Errorf("decompressBody unknown = %q", got)
	}
}
