package llmclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// MaxNonStreamingResponseBytes caps non-streaming upstream replies at 2 MiB.
const MaxNonStreamingResponseBytes = 2 * 1024 * 1024

// Options configures a Client.
//
// ExtraHeaders, TLSHandshakeTimeout, and ResponseHeaderTimeout are
// additive (Slice 7). Existing callers that leave them zero-valued get
// the same behavior as before the slice landed.
type Options struct {
	BaseURL               string
	APIKey                string
	Timeout               time.Duration // per-request, default 60s
	DialTimeout           time.Duration // default 5s
	IdleConnTimeout       time.Duration // default 90s
	TLSHandshakeTimeout   time.Duration // default 5s; judge sets 200ms
	ResponseHeaderTimeout time.Duration // default 30s; judge sets 200ms
	AllowedHosts          []string      // SSRF allowlist (mandatory; empty → error)
	AllowPrivateIPs       bool          // false in prod; true only for httptest
	AllowInsecureHTTP     bool          // false in prod; explicit local/test opt-in only
	TLSConfig             *tls.Config
	Logger                *slog.Logger
	ExtraHeaders          map[string]string // copied into every request
}

// Client is a per-tenant HTTP client for an OpenAI-compatible upstream.
type Client struct {
	base         *url.URL
	apiKey       string
	hc           *http.Client
	tr           *http.Transport
	logger       *slog.Logger
	allowed      map[string]struct{}
	extraHeaders map[string]string
}

// New constructs a Client.
func New(o Options) (*Client, error) {
	if o.BaseURL == "" {
		return nil, fmt.Errorf("%w: BaseURL required", ErrConfig)
	}
	if len(o.AllowedHosts) == 0 {
		return nil, fmt.Errorf("%w: AllowedHosts required", ErrConfig)
	}
	u, err := url.Parse(o.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("%w: parse BaseURL: %v", ErrConfig, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: BaseURL scheme must be http(s)", ErrConfig)
	}
	if u.Scheme != "https" && !o.AllowInsecureHTTP {
		return nil, fmt.Errorf("%w: BaseURL must use HTTPS", ErrConfig)
	}
	allowed := make(map[string]struct{}, len(o.AllowedHosts))
	for _, h := range o.AllowedHosts {
		allowed[strings.ToLower(h)] = struct{}{}
	}
	host := strings.ToLower(u.Hostname())
	if _, ok := allowed[host]; !ok {
		return nil, fmt.Errorf("%w: host %q not in AllowedHosts", ErrConfig, host)
	}
	if o.Timeout <= 0 {
		o.Timeout = 60 * time.Second
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = 5 * time.Second
	}
	if o.IdleConnTimeout <= 0 {
		o.IdleConnTimeout = 90 * time.Second
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	tr := newGuardedTransport(o)
	hc := &http.Client{
		Transport: tr,
		Timeout:   0, // streaming reads outlive Timeout; per-request ctx deadlines apply
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var hdrs map[string]string
	if len(o.ExtraHeaders) > 0 {
		hdrs = make(map[string]string, len(o.ExtraHeaders))
		for k, v := range o.ExtraHeaders {
			hdrs[k] = v
		}
	}
	return &Client{
		base:         u,
		apiKey:       o.APIKey,
		hc:           hc,
		tr:           tr,
		logger:       o.Logger,
		allowed:      allowed,
		extraHeaders: hdrs,
	}, nil
}

// Close releases idle transport connections.
func (c *Client) Close() error {
	c.tr.CloseIdleConnections()
	return nil
}

// ChatCompletions performs a non-streaming POST /v1/chat/completions and
// decodes the reply. Chat POSTs are NEVER retried (see retry.go).
func (c *Client) ChatCompletions(ctx context.Context, in *ChatRequest) (*ChatResponse, error) {
	if in == nil {
		return nil, fmt.Errorf("%w: nil request", ErrConfig)
	}
	if in.Stream {
		return nil, fmt.Errorf("%w: ChatCompletions does not accept Stream=true; use StreamChatCompletions", ErrConfig)
	}
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodPost, "/v1/chat/completions", body, "application/json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, ErrUpstreamRateLimited
	}
	if resp.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &APIError{Status: resp.StatusCode, Body: bodyBytes, Err: ErrUpstreamUnavailable}
	}
	limited := io.LimitReader(resp.Body, MaxNonStreamingResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %v", ErrUpstreamInvalidResponse, err)
	}
	if int64(len(raw)) > MaxNonStreamingResponseBytes {
		return nil, fmt.Errorf("%w: response exceeds %d bytes", ErrUpstreamInvalidResponse, MaxNonStreamingResponseBytes)
	}
	var out ChatResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%w: decode: %v", ErrUpstreamInvalidResponse, err)
	}
	return &out, nil
}

// ValidateModelsAccess performs a bounded GET /v1/models probe using the same
// SSRF guard, DNS pinning, host allowlist, redirect refusal, and credential
// handling as chat requests. It is intended for provider setup screens that
// need to validate a credential without creating a completion.
func (c *Client) ValidateModelsAccess(ctx context.Context) error {
	resp, err := c.do(ctx, http.MethodGet, "/v1/models", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if readErr != nil {
		return fmt.Errorf("%w: read models response: %v", ErrUpstreamInvalidResponse, readErr)
	}
	if len(body) > 4096 {
		return fmt.Errorf("%w: models response too large", ErrUpstreamInvalidResponse)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return &APIError{Status: resp.StatusCode, Body: body, Err: ErrUpstreamUnavailable}
	}
	return nil
}

// StreamChatCompletions performs a streaming POST /v1/chat/completions
// and returns a Stream the caller drives via Recv until io.EOF.
func (c *Client) StreamChatCompletions(ctx context.Context, in *ChatRequest) (*Stream, error) {
	if in == nil {
		return nil, fmt.Errorf("%w: nil request", ErrConfig)
	}
	in.Stream = true
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, http.MethodPost, "/v1/chat/completions", body, "application/json")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		resp.Body.Close()
		return nil, ErrUpstreamRateLimited
	}
	if resp.StatusCode >= 300 {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, &APIError{Status: resp.StatusCode, Body: bodyBytes, Err: ErrUpstreamUnavailable}
	}
	return newStream(resp.Body), nil
}

// do issues a request with full URL composition. Redirects are surfaced to
// the caller; chat POSTs do not retry.
func (c *Client) do(ctx context.Context, method, path string, body []byte, contentType string) (*http.Response, error) {
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + path
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range c.extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// Surface dial/SSRF errors verbatim where useful.
		if errors.Is(err, ErrSSRFBlocked) {
			return nil, ErrSSRFBlocked
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, ErrContextCanceled
		}
		return nil, fmt.Errorf("%w: %v", ErrUpstreamUnavailable, err)
	}
	// Redirect refusal: CheckRedirect set to ErrUseLastResponse, so any 3xx
	// flows through here. We treat redirects as upstream-unavailable.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, fmt.Errorf("%w: upstream returned redirect %d", ErrUpstreamUnavailable, resp.StatusCode)
	}
	return resp, nil
}
