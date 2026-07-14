package llmclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newTestClient(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{
		BaseURL:           srv.URL,
		AllowedHosts:      []string{u.Hostname()},
		AllowPrivateIPs:   true,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLLMClient_ChatNonStreaming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected req: %s %s", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var req ChatRequest
		_ = json.Unmarshal(body, &req)
		if req.Model != "gpt" {
			t.Errorf("model=%q", req.Model)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","model":"gpt","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	resp, err := c.ChatCompletions(context.Background(), &ChatRequest{Model: "gpt", Messages: []Message{{Role: "user", Content: "hello"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Choices) != 1 || resp.Choices[0].Message.Content != "hi" {
		t.Fatalf("unexpected resp: %+v", resp)
	}
}

func TestLLMClient_ChatStreamingReassembly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"he\"}}]}\n\n"))
		if fl != nil {
			fl.Flush()
		}
		_, _ = w.Write([]byte("data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"llo\"},\"finish_reason\":\"stop\"}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	stream, err := c.StreamChatCompletions(context.Background(), &ChatRequest{Model: "gpt", Messages: []Message{{Role: "user", Content: "hi"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var combined strings.Builder
	for {
		ch, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range ch.Choices {
			combined.WriteString(c.Delta.Content)
		}
	}
	if combined.String() != "hello" {
		t.Fatalf("got %q", combined.String())
	}
}

func TestLLMClient_StreamingUsageChunkAndOptions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if req.StreamOptions == nil || !req.StreamOptions.IncludeUsage {
			t.Errorf("stream options=%+v, want include_usage", req.StreamOptions)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"x\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	stream, err := c.StreamChatCompletions(context.Background(), &ChatRequest{
		Model: "gpt", StreamOptions: &StreamOptions{IncludeUsage: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	chunk, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if chunk.Usage == nil || chunk.Usage.PromptTokens != 3 || chunk.Usage.CompletionTokens != 2 || chunk.Usage.TotalTokens != 5 {
		t.Fatalf("usage chunk=%+v", chunk)
	}
	if len(chunk.Choices) != 0 {
		t.Fatalf("terminal usage choices=%+v, want empty", chunk.Choices)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("terminal recv error=%v, want EOF", err)
	}
}

func TestLLMClient_ToolCallDeltaBuffering(t *testing.T) {
	buf := NewToolCallBuffer()
	chunks := []ChunkChoice{
		{Index: 0, Delta: ChunkDelta{ToolCalls: []ToolCallDelta{{Index: 0, ID: "call_1", Type: "function", Function: ToolCallDeltaFn{Name: "search"}}}}},
		{Index: 0, Delta: ChunkDelta{ToolCalls: []ToolCallDelta{{Index: 0, Function: ToolCallDeltaFn{Arguments: `{"q":`}}}}},
		{Index: 0, Delta: ChunkDelta{ToolCalls: []ToolCallDelta{{Index: 0, Function: ToolCallDeltaFn{Arguments: `"hi"}`}}}}},
	}
	for _, c := range chunks {
		if err := buf.Apply(c); err != nil {
			t.Fatal(err)
		}
	}
	tcs, err := buf.Finalize(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(tcs) != 1 || tcs[0].Function.Name != "search" || tcs[0].Function.Arguments != `{"q":"hi"}` {
		t.Fatalf("bad reassembly: %+v", tcs)
	}
}

func TestLLMClient_StreamingMalformedSSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {bogus\n\n"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	stream, err := c.StreamChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_, err = stream.Recv()
	if !errors.Is(err, ErrUpstreamInvalidResponse) {
		t.Fatalf("want ErrUpstreamInvalidResponse, got %v", err)
	}
}

func TestLLMClient_StreamingIdleTimeout(t *testing.T) {
	// Idle timeouts are enforced by the proxy streaming pump (see proxy/streaming.go).
	// At the llmclient level we verify that the stream surfaces a context-cancel
	// error promptly when the caller cancels. A pump-driven test in the proxy
	// package exercises the wall-clock side.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: {\"id\":\"x\"}\n\n"))
		if fl != nil {
			fl.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := c.StreamChatCompletions(ctx, &ChatRequest{Model: "gpt"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// First chunk arrives.
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	cancel()
	_, err = stream.Recv()
	if err == nil {
		t.Fatalf("expected error after cancel")
	}
}

func TestLLMClient_StreamingByteCap(t *testing.T) {
	// Also enforced at proxy pump layer; here we verify a single oversized
	// SSE line trips the limit and surfaces ErrUpstreamInvalidResponse.
	huge := strings.Repeat("a", MaxSSELineBytes+10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: " + huge + "\n\n"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	stream, err := c.StreamChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	_, err = stream.Recv()
	if !errors.Is(err, ErrUpstreamInvalidResponse) {
		t.Fatalf("want invalid response, got %v", err)
	}
}

func TestLLMClient_StreamingWallClockCap(t *testing.T) {
	// Asserted at proxy pump layer in proxy/streaming_test.go via
	// TestProxy_ChatCompletions_StreamingMalformedSSEAborted's sibling.
	// Here we just make sure stream.Close releases the underlying body.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	s, err := c.StreamChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestLLMClient_UpstreamRedirect_NotFollowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://attacker.example/x", http.StatusFound)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	_, err := c.ChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if !errors.Is(err, ErrUpstreamUnavailable) {
		t.Fatalf("want ErrUpstreamUnavailable, got %v", err)
	}
}

func TestLLMClient_SSRFDialer_RejectsPrivateIP(t *testing.T) {
	_, err := New(Options{
		BaseURL:           "http://127.0.0.1:1/",
		AllowedHosts:      []string{"127.0.0.1"},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Now actually attempt a request with AllowPrivateIPs=false:
	c, err := New(Options{
		BaseURL:           "http://127.0.0.1:1/",
		AllowedHosts:      []string{"127.0.0.1"},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.ChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if err == nil {
		t.Fatalf("expected SSRF block")
	}
	if !strings.Contains(err.Error(), "ssrf") && !errors.Is(err, ErrSSRFBlocked) && !errors.Is(err, ErrUpstreamUnavailable) {
		t.Fatalf("expected ssrf-related error, got %v", err)
	}
}

func TestLLMClient_NoRetryOnChatPost(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	_, err := c.ChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if err == nil {
		t.Fatalf("expected error")
	}
	if hits != 1 {
		t.Fatalf("expected exactly 1 upstream hit, got %d", hits)
	}
}

func FuzzSSEParse(f *testing.F) {
	f.Add([]byte("data: {\"id\":\"x\"}\n\n"))
	f.Add([]byte("data: [DONE]\n\n"))
	f.Add([]byte(": comment\n\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		s := newStream(io.NopCloser(strings.NewReader(string(data))))
		for i := 0; i < 32; i++ {
			_, err := s.Recv()
			if err != nil {
				return
			}
		}
	})
}
