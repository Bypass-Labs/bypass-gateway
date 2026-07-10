package llmclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNew_RejectsEmptyBaseURL(t *testing.T) {
	if _, err := New(Options{AllowedHosts: []string{"x"}}); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}

func TestNew_RejectsEmptyAllowedHosts(t *testing.T) {
	if _, err := New(Options{BaseURL: "http://x"}); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}

func TestNew_RejectsHTTPWithoutExplicitDevelopmentOptIn(t *testing.T) {
	if _, err := New(Options{BaseURL: "http://api.example", AllowedHosts: []string{"api.example"}}); !errors.Is(err, ErrConfig) {
		t.Fatalf("expected ErrConfig for insecure HTTP, got %v", err)
	}
	if _, err := New(Options{
		BaseURL: "http://api.example", AllowedHosts: []string{"api.example"}, AllowInsecureHTTP: true,
	}); err != nil {
		t.Fatalf("explicit insecure HTTP opt-in rejected: %v", err)
	}
}

func TestNew_RejectsBadScheme(t *testing.T) {
	if _, err := New(Options{BaseURL: "ftp://x", AllowedHosts: []string{"x"}}); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}

func TestNew_RejectsHostNotInAllowlist(t *testing.T) {
	if _, err := New(Options{BaseURL: "http://x.example", AllowedHosts: []string{"y.example"}}); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}

func TestIsUnsafeIP_Cases(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"192.168.1.1", true},
		{"172.16.0.1", true},
		{"169.254.1.1", true},
		{"100.64.0.1", true},
		{"::1", true},
		{"fc00::1", true},
		{"0.0.0.0", true},
		{"8.8.8.8", false},
		{"1.1.1.1", false},
	}
	for _, tc := range cases {
		got := isUnsafeIP(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("ip=%s want=%v got=%v", tc.ip, tc.want, got)
		}
	}
}

func TestChatCompletions_RejectsStreamFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	_, err := c.ChatCompletions(context.Background(), &ChatRequest{Model: "x", Stream: true})
	if !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
}

func TestChatCompletions_NilRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	_, err := c.ChatCompletions(context.Background(), nil)
	if err == nil {
		t.Fatal("want error")
	}
}

func TestChatCompletions_RateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	_, err := c.ChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if !errors.Is(err, ErrUpstreamRateLimited) {
		t.Fatal(err)
	}
}

func TestStream_NilRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	_, err := c.StreamChatCompletions(context.Background(), nil)
	if err == nil {
		t.Fatal("want error")
	}
}

func TestStream_RateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)
	defer c.Close()
	_, err := c.StreamChatCompletions(context.Background(), &ChatRequest{Model: "gpt"})
	if !errors.Is(err, ErrUpstreamRateLimited) {
		t.Fatal(err)
	}
}

func TestStream_ToolCallBuffer_OutOfBounds(t *testing.T) {
	buf := NewToolCallBuffer()
	if err := buf.Apply(ChunkChoice{Index: -1}); err == nil {
		t.Fatal("expected oob error")
	}
	if err := buf.Apply(ChunkChoice{Index: 0, Delta: ChunkDelta{ToolCalls: []ToolCallDelta{{Index: -5}}}}); err == nil {
		t.Fatal("expected oob error")
	}
}

func TestStream_ToolCallBuffer_NonJSON(t *testing.T) {
	buf := NewToolCallBuffer()
	_ = buf.Apply(ChunkChoice{Index: 0, Delta: ChunkDelta{ToolCalls: []ToolCallDelta{{Index: 0, Function: ToolCallDeltaFn{Name: "f", Arguments: "not json"}}}}})
	if _, err := buf.Finalize(0); err == nil {
		t.Fatal("expected json error")
	}
}

func TestAPIError_Format(t *testing.T) {
	e := &APIError{Status: 500, Body: []byte("oops"), Err: ErrUpstreamUnavailable}
	if !strings.Contains(e.Error(), "upstream") {
		t.Fatal(e.Error())
	}
	if !errors.Is(e, ErrUpstreamUnavailable) {
		t.Fatal("unwrap")
	}
	e2 := &APIError{}
	_ = e2.Error()
}

func TestClose_Idempotent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c := newTestClient(t, srv)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStream_BadLineCountThenAbort(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < MaxBadSSELines+5; i++ {
		sb.WriteString("garbage line\n")
	}
	s := newStream(io.NopCloser(strings.NewReader(sb.String())))
	defer s.Close()
	_, err := s.Recv()
	if !errors.Is(err, ErrUpstreamInvalidResponse) {
		t.Fatal(err)
	}
}

func TestSSRFGuard_BlocksLiteralPrivateIP(t *testing.T) {
	c, err := New(Options{
		BaseURL: "http://10.0.0.1:80/", AllowedHosts: []string{"10.0.0.1"}, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.ChatCompletions(context.Background(), &ChatRequest{Model: "x"})
	if err == nil {
		t.Fatal("expected ssrf block")
	}
}

func TestChatRequestJSONBackwardCompat(t *testing.T) {
	// The Slice-7 additive fields (Temperature, Seed, ResponseFormat)
	// must marshal byte-identically to the pre-Slice-7 shape when left
	// at their zero value. This guards the wire-format compatibility
	// promise in plan §14.
	req := ChatRequest{Model: "gpt", Messages: []Message{{Role: "user", Content: "hi"}}}
	got, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"model":"gpt","messages":[{"role":"user","content":"hi"}]}`
	if string(got) != want {
		t.Fatalf("byte-incompat:\n got  %s\n want %s", string(got), want)
	}
}

func TestClient_CleansPathConcat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path=%s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","choices":[]}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	c, err := New(Options{BaseURL: u.String(), AllowedHosts: []string{u.Hostname()}, AllowPrivateIPs: true, AllowInsecureHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ChatCompletions(context.Background(), &ChatRequest{Model: "x"}); err != nil {
		t.Fatal(err)
	}
}

// TestToolCallBuffer_ChoiceIndices verifies that ChoiceIndices returns all
// stored choice indices (including high-numbered ones that the old 0..15 loop
// would miss — defect 2).
func TestToolCallBuffer_ChoiceIndices(t *testing.T) {
	buf := NewToolCallBuffer()
	_ = buf.Apply(ChunkChoice{Index: 0, Delta: ChunkDelta{ToolCalls: []ToolCallDelta{{Index: 0, ID: "c0", Function: ToolCallDeltaFn{Name: "f0", Arguments: "{}"}}}}})
	_ = buf.Apply(ChunkChoice{Index: 17, Delta: ChunkDelta{ToolCalls: []ToolCallDelta{{Index: 0, ID: "c17", Function: ToolCallDeltaFn{Name: "f17", Arguments: "{}"}}}}})
	indices := buf.ChoiceIndices()
	if len(indices) != 2 {
		t.Fatalf("expected 2 indices, got %v", indices)
	}
	// Must be sorted.
	if indices[0] != 0 || indices[1] != 17 {
		t.Fatalf("expected [0 17], got %v", indices)
	}
	// After Consume(0), only index 17 should remain.
	buf.Consume(0)
	indices = buf.ChoiceIndices()
	if len(indices) != 1 || indices[0] != 17 {
		t.Fatalf("expected [17] after Consume(0), got %v", indices)
	}
}
