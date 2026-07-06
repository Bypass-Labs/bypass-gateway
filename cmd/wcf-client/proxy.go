// proxy.go — local HTTP proxy that intercepts AI-bound traffic.
package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Known AI API hostnames whose traffic should be routed through the gateway.
var aiHosts = map[string]bool{
	"api.openai.com":                    true,
	"api.anthropic.com":                 true,
	"generativelanguage.googleapis.com": true,
	"api.cohere.ai":                     true,
	"api.mistral.ai":                    true,
	"api.groq.com":                      true,
	"api.x.ai":                          true,
	"grok.com":                          true,
	"openrouter.ai":                     true,
	"api.perplexity.ai":                 true,
	"chatgpt.com":                       true,
	"claude.ai":                         true,
}

// aiProviders maps AI hosts to display names for the dashboard.
var aiProviders = map[string]string{
	"api.openai.com":                    "OpenAI",
	"api.anthropic.com":                 "Anthropic",
	"generativelanguage.googleapis.com": "Google AI",
	"api.cohere.ai":                     "Cohere",
	"api.mistral.ai":                    "Mistral",
	"api.groq.com":                      "Groq",
	"api.x.ai":                          "xAI",
	"grok.com":                          "Grok",
	"openrouter.ai":                     "OpenRouter",
	"api.perplexity.ai":                 "Perplexity",
	"chatgpt.com":                       "ChatGPT",
	"claude.ai":                         "Claude",
}

// pacScript builds a proxy auto-config (PAC) that routes ONLY the known AI
// hosts through proxyAddr and sends everything else DIRECT. WinINET fetches
// this from AutoConfigURL. This bounds the blast radius: if the WCF proxy
// stops, general browsing stays DIRECT and keeps working — instead of the
// whole machine losing internet because the OS was pointed at a dead proxy.
// AI hosts are intentionally fail-closed (no "; DIRECT" fallback) so AI
// traffic cannot silently bypass inspection while the proxy is down.
func pacScript(proxyAddr string) string {
	hosts := make([]string, 0, len(aiHosts))
	for h := range aiHosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts) // deterministic output

	var conds strings.Builder
	for i, h := range hosts {
		if i > 0 {
			conds.WriteString(" ||\n      ")
		}
		conds.WriteString(`host == "` + h + `"`)
	}

	return `function FindProxyForURL(url, host) {
  host = host.toLowerCase();
  if (` + conds.String() + `) {
    return "PROXY ` + proxyAddr + `";
  }
  return "DIRECT";
}
`
}

// Proxy is a local HTTP proxy that intercepts AI-bound requests and
// rewrites them to go through the WCF gateway.
type Proxy struct {
	cfg       *Config
	ca        *WFCA // nil = TLS inspection disabled (opaque tunnels)
	server    *http.Server
	stats     ProxyStats
	reqLog    RequestLog
	providers ProviderTracker
	timeline  HourlyTimeline
	started   time.Time
	enforcer  atomic.Pointer[PolicyEnforcer] // nil when not in org mode; published/read concurrently
	update    atomic.Pointer[UpdateInfo]     // latest update-check result; nil until first check
}

// Enforcer returns the active policy enforcer, or nil. Safe for concurrent use.
func (p *Proxy) Enforcer() *PolicyEnforcer { return p.enforcer.Load() }

// SetEnforcer publishes the policy enforcer for concurrent readers.
func (p *Proxy) SetEnforcer(e *PolicyEnforcer) { p.enforcer.Store(e) }

// Update returns the latest update-check result, or nil. Safe for concurrent use.
func (p *Proxy) Update() *UpdateInfo { return p.update.Load() }

// SetUpdate publishes the latest update-check result for concurrent readers.
func (p *Proxy) SetUpdate(u *UpdateInfo) { p.update.Store(u) }

// ProxyStats tracks request counters.
type ProxyStats struct {
	Proxied atomic.Int64
	Direct  atomic.Int64
	Blocked atomic.Int64
	Errors  atomic.Int64
}

// ProxySnapshot is a JSON-serializable stats snapshot.
type ProxySnapshot struct {
	Proxied int64 `json:"proxied"`
	Direct  int64 `json:"direct"`
	Blocked int64 `json:"blocked"`
	Errors  int64 `json:"errors"`
}

func (s *ProxyStats) Snapshot() ProxySnapshot {
	return ProxySnapshot{
		Proxied: s.Proxied.Load(),
		Direct:  s.Direct.Load(),
		Blocked: s.Blocked.Load(),
		Errors:  s.Errors.Load(),
	}
}

// RequestEntry records a single proxied/direct request for the dashboard.
type RequestEntry struct {
	Timestamp    time.Time `json:"timestamp"`
	Host         string    `json:"host"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Action       string    `json:"action"` // "proxied", "direct", "blocked", "error"
	Provider     string    `json:"provider,omitempty"`
	StatusCode   int       `json:"status_code,omitempty"`
	DurationMs   int64     `json:"duration_ms,omitempty"`
	TTFBMs       int64     `json:"ttfb_ms,omitempty"`
	BytesIn      int64     `json:"bytes_in,omitempty"`
	Verdict      string    `json:"verdict,omitempty"`
	Detection    string    `json:"detection,omitempty"`
	MatchedRules []string  `json:"matched_rules,omitempty"`
	RequestID    string    `json:"request_id,omitempty"`
	Model        string    `json:"model,omitempty"`
	RequestBody  string    `json:"request_body,omitempty"`
	ResponseBody string    `json:"response_body,omitempty"`
	Streaming    bool      `json:"streaming,omitempty"`

	// Parsed conversation fields.
	UserPrompt     string `json:"user_prompt,omitempty"`
	AIResponse     string `json:"ai_response,omitempty"`
	IsConversation bool   `json:"is_conversation,omitempty"`

	// Token usage from API response.
	InputTokens  int `json:"input_tokens,omitempty"`
	OutputTokens int `json:"output_tokens,omitempty"`
	TotalTokens  int `json:"total_tokens,omitempty"`

	// Full transaction detail (Charles Proxy parity).
	FullURL         string            `json:"full_url,omitempty"`
	QueryParams     map[string]string `json:"query_params,omitempty"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	HTTPVersion     string            `json:"http_version,omitempty"`
	RemoteAddr      string            `json:"remote_addr,omitempty"`
	TLSVersion      string            `json:"tls_version,omitempty"`
	TLSCipher       string            `json:"tls_cipher,omitempty"`
	ReqHeaderSize   int64             `json:"req_header_size,omitempty"`
	ReqBodySize     int64             `json:"req_body_size,omitempty"`
	RespHeaderSize  int64             `json:"resp_header_size,omitempty"`
	RespBodySize    int64             `json:"resp_body_size,omitempty"`
}

const maxBodyCapture = 256 * 1024 // 256 KB per request/response body (capture only)

const maxRequestLog = 200

// RequestLog is a thread-safe ring buffer of recent requests.
type RequestLog struct {
	mu      sync.Mutex
	entries []RequestEntry
}

func (l *RequestLog) Add(e RequestEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= maxRequestLog {
		l.entries = l.entries[1:]
	}
	l.entries = append(l.entries, e)
}

// Recent returns up to n most recent entries, newest first.
func (l *RequestLog) Recent(n int) []RequestEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	total := len(l.entries)
	if n > total {
		n = total
	}
	out := make([]RequestEntry, n)
	for i := 0; i < n; i++ {
		out[i] = l.entries[total-1-i]
	}
	return out
}

// ProviderEntry tracks per-provider usage stats.
type ProviderEntry struct {
	Name     string    `json:"name"`
	Host     string    `json:"host"`
	Requests int64     `json:"requests"`
	Errors   int64     `json:"errors"`
	LastSeen time.Time `json:"last_seen"`
}

// ProviderTracker aggregates stats per AI provider.
type ProviderTracker struct {
	mu    sync.Mutex
	stats map[string]*ProviderEntry
}

func (t *ProviderTracker) Track(host string, isError bool) {
	name := aiProviders[host]
	if name == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stats == nil {
		t.stats = make(map[string]*ProviderEntry)
	}
	e, ok := t.stats[host]
	if !ok {
		e = &ProviderEntry{Name: name, Host: host}
		t.stats[host] = e
	}
	e.Requests++
	e.LastSeen = time.Now()
	if isError {
		e.Errors++
	}
}

func (t *ProviderTracker) Breakdown() []ProviderEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]ProviderEntry, 0, len(t.stats))
	for _, e := range t.stats {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Requests > out[j].Requests })
	return out
}

// TimelineBucket is a single hour in the activity timeline.
type TimelineBucket struct {
	Hour  time.Time `json:"hour"`
	Count int64     `json:"count"`
}

// HourlyTimeline tracks AI request volume per hour for the last 24 hours.
type HourlyTimeline struct {
	mu      sync.Mutex
	buckets [24]int64
	baseTs  time.Time // start of the hour for buckets[0]
}

func (h *HourlyTimeline) Record() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UTC()
	currentHour := now.Truncate(time.Hour)

	if h.baseTs.IsZero() {
		h.baseTs = currentHour.Add(-23 * time.Hour)
	}

	// Advance the base if needed, zeroing expired buckets.
	for currentHour.Sub(h.baseTs) >= 24*time.Hour {
		// Shift: drop oldest bucket, add a new zero bucket.
		copy(h.buckets[:], h.buckets[1:])
		h.buckets[23] = 0
		h.baseTs = h.baseTs.Add(time.Hour)
	}

	idx := int(currentHour.Sub(h.baseTs) / time.Hour)
	if idx >= 0 && idx < 24 {
		h.buckets[idx]++
	}
}

func (h *HourlyTimeline) Buckets() []TimelineBucket {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().UTC()
	currentHour := now.Truncate(time.Hour)

	if h.baseTs.IsZero() {
		h.baseTs = currentHour.Add(-23 * time.Hour)
	}

	// Advance stale buckets.
	for currentHour.Sub(h.baseTs) >= 24*time.Hour {
		copy(h.buckets[:], h.buckets[1:])
		h.buckets[23] = 0
		h.baseTs = h.baseTs.Add(time.Hour)
	}

	out := make([]TimelineBucket, 24)
	for i := 0; i < 24; i++ {
		out[i] = TimelineBucket{
			Hour:  h.baseTs.Add(time.Duration(i) * time.Hour),
			Count: h.buckets[i],
		}
	}
	return out
}

// directTransport is used for upstream forwarding. It MUST NOT use the
// ambient proxy (HTTPS_PROXY) because WCF sets that to point at itself,
// which would cause a self-loop. Proxy: nil means "connect directly."
var directTransport = &http.Transport{
	Proxy:                 nil,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 30 * time.Second,
	MaxIdleConns:          100,
	IdleConnTimeout:       90 * time.Second,
	// DisableCompression prevents the Transport from transparently
	// decompressing gzip/deflate responses. Without this, the transport
	// may auto-decompress the body while leaving Content-Encoding: gzip
	// in the headers — the client then tries to gunzip plaintext.
	DisableCompression: true,
	// Force HTTP/1.1 to upstream — disable HTTP/2 negotiation. The MITM
	// speaks HTTP/1.1 to the client, so relaying an HTTP/2 response
	// requires h2→h1 framing conversion (Content-Length, Transfer-Encoding,
	// etc.) which causes subtle mismatches. Using HTTP/1.1 end-to-end
	// means the upstream response is already properly framed.
	TLSNextProto: make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
}

// NewProxy creates a new local proxy bound to cfg.ProxyAddr.
func NewProxy(cfg *Config, ca *WFCA) *Proxy {
	p := &Proxy{cfg: cfg, ca: ca, started: time.Now()}
	p.server = &http.Server{
		Addr:              cfg.ProxyAddr,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return p
}

// TLSEnabled reports whether TLS interception is available.
func (p *Proxy) TLSEnabled() bool { return p.ca != nil }

// Uptime returns how long the proxy has been running.
func (p *Proxy) Uptime() time.Duration { return time.Since(p.started) }

// RecentRequests returns up to n most recent request log entries.
func (p *Proxy) RecentRequests(n int) []RequestEntry { return p.reqLog.Recent(n) }

// ProviderBreakdown returns per-provider usage stats sorted by request count.
func (p *Proxy) ProviderBreakdown() []ProviderEntry { return p.providers.Breakdown() }

// TimelineBuckets returns 24 hourly buckets of AI request volume.
func (p *Proxy) TimelineBuckets() []TimelineBucket { return p.timeline.Buckets() }

// Start begins accepting connections. Blocks until the server is shut down.
func (p *Proxy) Start() error {
	slog.Info("proxy_listening", "addr", p.cfg.ProxyAddr)
	err := p.server.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// Shutdown gracefully stops the proxy.
func (p *Proxy) Shutdown(ctx context.Context) error {
	return p.server.Shutdown(ctx)
}

// goSafe runs fn in a goroutine with panic recovery. Background goroutines run
// OUTSIDE net/http's per-request recover boundary, so an unhandled panic in one
// would crash the whole process — which leaves the system proxy pointed at a
// now-dead localhost port and cuts all internet on the machine. Recovering here
// keeps a background failure from becoming a machine-wide outage.
func goSafe(task string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("goroutine_panic_recovered", "task", task, "panic", r)
			}
		}()
		fn()
	}()
}

// reportUsageAsync sends a usage event to the gateway in the background.
// Only fires in org mode when a TenantURL is configured.
func (p *Proxy) reportUsageAsync(e RequestEntry) {
	snap := p.cfg.Snapshot()
	if snap.Mode != "org" || snap.TenantURL == "" || snap.AppID == "" {
		return
	}
	goSafe("usage_report", func() {
		hostname, _ := os.Hostname()
		username := os.Getenv("USER")
		if username == "" {
			username = os.Getenv("USERNAME")
		}
		payload := map[string]any{
			"device_id":     hostname + "/" + username,
			"hostname":      hostname,
			"username":      username,
			"app_id":        snap.AppID,
			"provider":      e.Provider,
			"model":         e.Model,
			"host":          e.Host,
			"path":          e.Path,
			"status_code":   e.StatusCode,
			"duration_ms":   e.DurationMs,
			"input_tokens":  e.InputTokens,
			"output_tokens": e.OutputTokens,
			"total_tokens":  e.TotalTokens,
			"user_prompt":   truncateStr(e.UserPrompt, 500),
			"ai_response":   truncateStr(e.AIResponse, 500),
			"streaming":     e.Streaming,
			"verdict":       e.Verdict,
			"detection":     e.Detection,
			"matched_rules": e.MatchedRules,
		}
		body, _ := json.Marshal(payload)
		url := strings.TrimRight(snap.TenantURL, "/") + "/api/client/usage"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if snap.AuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+snap.AuthToken)
		}
		resp, err := directTransport.RoundTrip(req)
		if err != nil {
			slog.Debug("usage_report_failed", "err", err)
			return
		}
		resp.Body.Close()
		slog.Debug("usage_reported", "status", resp.StatusCode, "host", e.Host)
	})
}

// ServeHTTP handles both CONNECT tunnels and plain HTTP requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// handleConnect handles HTTPS CONNECT tunnels. For AI hosts with TLS
// inspection enabled, it terminates TLS and inspects the request content.
// For all other hosts (or when TLS inspection is off), it tunnels opaquely.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	provider := aiProviders[host]

	// Try TLS interception for AI hosts when CA is available.
	if aiHosts[host] && p.ca != nil {
		p.handleConnectMITM(w, r, host, provider)
		return
	}

	// Opaque tunnel (no inspection).
	p.handleConnectTunnel(w, r, host, provider)
}

// handleConnectMITM intercepts TLS for AI hosts: terminates TLS with the
// client using a leaf cert from the WCF CA, reads the HTTP request in
// cleartext, and forwards it to the upstream (or gateway).
func (p *Proxy) handleConnectMITM(w http.ResponseWriter, r *http.Request, host, provider string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}

	// Hijack BEFORE WriteHeader to avoid Go injecting extra headers
	// (Content-Type, Date) into the CONNECT response. Some HTTP clients
	// misinterpret those as a response body and consume TLS bytes.
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()
	bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	if err := bufrw.Flush(); err != nil {
		return
	}

	// Wrap the connection so any bytes already buffered in the reader
	// (e.g. a pipelined TLS ClientHello) are drained before reading
	// from the raw socket. Discarding the bufio.Reader loses those
	// bytes and causes a TLS handshake deadlock for eager clients.
	var tlsRaw net.Conn = clientConn
	if bufrw.Reader.Buffered() > 0 {
		tlsRaw = &peekedConn{Conn: clientConn, r: bufrw.Reader}
	}

	// Generate a leaf cert for this host and do the TLS handshake.
	leafCert, err := p.ca.LeafCert(host)
	if err != nil {
		slog.Warn("mitm_leaf_cert_failed", "host", host, "err", err)
		p.stats.Errors.Add(1)
		return
	}

	tlsConn := tls.Server(tlsRaw, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		// Force HTTP/1.1 via ALPN — without this, clients may negotiate
		// h2 and send HTTP/2 frames that http.ReadRequest cannot parse.
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.HandshakeContext(context.Background()); err != nil {
		slog.Debug("mitm_handshake_failed", "host", host, "err", err)
		p.stats.Errors.Add(1)
		// Client doesn't trust WCF CA — fall back silently.
		return
	}
	defer tlsConn.Close()

	// Read decrypted HTTP requests from the client.
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			break // client closed or invalid
		}

		// Always forward directly to the real upstream (visibility mode).
		// Usage is reported to the gateway asynchronously after capture.
		req.URL.Host = host
		req.URL.Scheme = "https"
		req.RequestURI = ""

		// Capture request headers + body (read fully, store truncated).
		reqHeaders := captureHeaders(req.Header)
		reqHdrSize := headerSize(req.Header)
		fullURL := "https://" + host + req.URL.RequestURI()
		qp := parseQueryParams(req.URL.RequestURI())

		var reqBodyStr, reqBodyFull, model string
		var reqBodySize int64
		if req.Body != nil && req.Method != http.MethodGet {
			// Handle Expect: 100-continue — the client won't send the body
			// until it receives an interim 100 response. Without this,
			// io.ReadAll blocks forever (client waits for 100, we wait for body).
			if strings.EqualFold(req.Header.Get("Expect"), "100-continue") {
				tlsConn.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
			}
			reqBytes, err := io.ReadAll(req.Body)
			req.Body.Close()
			if err != nil {
				slog.Warn("mitm_read_body_error", "host", host, "err", err, "bytes_read", len(reqBytes))
			}
			reqBodySize = int64(len(reqBytes))
			reqBodyStr = truncateStr(string(reqBytes), maxBodyCapture)
			reqBodyFull = string(reqBytes) // full body for DLP — display uses the truncated copy
			req.Body = io.NopCloser(bytes.NewReader(reqBytes))
			req.ContentLength = int64(len(reqBytes))
			req.TransferEncoding = nil
			req.Header.Del("Transfer-Encoding")
			req.Header.Del("Expect")
			model = extractModel(reqBytes)
		}

		// --- Enforcement: evaluate policies before forwarding ---
		if enf := p.enforcer.Load(); enf != nil {
			// Check provider block.
			if v := enf.EvaluateProvider(host, provider, model, req.URL.Path); v != nil {
				p.stats.Blocked.Add(1)
				blockedBody, _ := json.Marshal(map[string]string{
					"error":  v.Reason,
					"rule":   v.Rule,
					"type":   "policy_block",
					"detail": "Request blocked by WCF organization policy",
				})
				blockedResp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nX-WCF-Blocked: true\r\n\r\n%s", len(blockedBody), blockedBody)
				tlsConn.Write([]byte(blockedResp))
				p.reqLog.Add(RequestEntry{
					Timestamp: time.Now(), Host: host, Method: req.Method,
					Path: req.URL.Path, Action: "blocked", Provider: provider,
					Model: model, StatusCode: 403, Verdict: "block",
					Detection: v.Label, MatchedRules: []string{v.Rule},
					UserPrompt: extractUserPrompt([]byte(reqBodyStr)),
				})
				p.reportUsageAsync(RequestEntry{
					Host: host, Provider: provider, Model: model, Path: req.URL.Path,
					StatusCode: 403, Verdict: "block", Detection: v.Label,
				})
				continue
			}
			// Check content DLP against the FULL body (not the truncated capture).
			if v := enf.EvaluateContent(reqBodyFull); v != nil {
				p.stats.Blocked.Add(1)
				blockedBody, _ := json.Marshal(map[string]string{
					"error":  v.Reason,
					"rule":   v.Rule,
					"type":   "content_block",
					"detail": "Request blocked: sensitive content detected (" + v.Label + ")",
				})
				blockedResp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nX-WCF-Blocked: true\r\n\r\n%s", len(blockedBody), blockedBody)
				tlsConn.Write([]byte(blockedResp))
				p.reqLog.Add(RequestEntry{
					Timestamp: time.Now(), Host: host, Method: req.Method,
					Path: req.URL.Path, Action: "blocked", Provider: provider,
					Model: model, StatusCode: 403, Verdict: "block",
					Detection:    v.Label + " (" + v.Redact + ")",
					MatchedRules: []string{v.Rule},
					UserPrompt:   extractUserPrompt([]byte(reqBodyStr)),
				})
				p.reportUsageAsync(RequestEntry{
					Host: host, Provider: provider, Model: model, Path: req.URL.Path,
					StatusCode: 403, Verdict: "block", Detection: v.Label,
				})
				continue
			}
		}

		start := time.Now()
		resp, err := directTransport.RoundTrip(req)
		if err != nil {
			p.stats.Errors.Add(1)
			p.providers.Track(host, true)
			tlsConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
			break
		}
		ttfbMs := time.Since(start).Milliseconds()

		// Verdict headers are only present when enforcement mode routes
		// through a gateway (future). Extract them if present.
		var verdict, detection, requestID string
		var matchedRules []string
		if v := resp.Header.Get("X-AIFW-Verdict"); v != "" {
			verdict = v
			detection = resp.Header.Get("X-AIFW-Detection")
			requestID = resp.Header.Get("X-AIFW-Request-Id")
			if mr := resp.Header.Get("X-AIFW-Matched-Rules"); mr != "" {
				matchedRules = strings.Split(mr, ",")
			}
			resp.Header.Del("X-AIFW-Verdict")
			resp.Header.Del("X-AIFW-Detection")
			resp.Header.Del("X-AIFW-Matched-Rules")
			resp.Header.Del("X-AIFW-Request-Id")
		}

		// Capture response headers.
		respHeaders := captureHeaders(resp.Header)
		respHdrSize := headerSize(resp.Header)

		// TLS info from upstream connection.
		var tlsVer, tlsCipher, remoteAddr string
		if resp.TLS != nil {
			tlsVer = tlsVersionName(resp.TLS.Version)
			tlsCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
			remoteAddr = resp.TLS.ServerName
		}

		// Capture response body: tee into a buffer while writing to client.
		ct := resp.Header.Get("Content-Type")
		isSSE := strings.HasPrefix(ct, "text/event-stream")

		var respCapture bytes.Buffer
		resp.Body = readCloser{
			Reader: io.TeeReader(resp.Body, &limitWriter{w: &respCapture, n: maxBodyCapture}),
			Closer: resp.Body,
		}

		// Force HTTP/1.1 — the MITM speaks HTTP/1.1 with the client even
		// if the upstream responded with HTTP/2.
		resp.ProtoMajor = 1
		resp.ProtoMinor = 1
		resp.Proto = "HTTP/1.1"

		// Ensure Content-Length is set so the client knows when the body ends.
		// HTTP/2 responses may omit it (framing is built into h2).
		// LimitReader bounds memory use for large/streaming responses that omit
		// Content-Length — anything beyond maxBodyCapture is dropped cleanly.
		if resp.ContentLength < 0 && resp.Header.Get("Transfer-Encoding") == "" {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyCapture))
			resp.Body.Close()
			resp.ContentLength = int64(len(body))
			resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
			resp.Body = io.NopCloser(bytes.NewReader(body))
			// Reset capture buffer — the first TeeReader already wrote
			// these bytes; re-wrapping would double them ("Paris.Paris.").
			respCapture.Reset()
			resp.Body = readCloser{
				Reader: io.TeeReader(resp.Body, &limitWriter{w: &respCapture, n: maxBodyCapture}),
				Closer: resp.Body,
			}
		}

		// Write response back to decrypted client stream.
		if err := resp.Write(tlsConn); err != nil {
			slog.Debug("mitm_write_failed", "host", host, "err", err)
		}
		resp.Body.Close()
		durationMs := time.Since(start).Milliseconds()

		// Decode captured response body.
		compressedSize := int64(respCapture.Len())
		respBody := decompressBody(respCapture.Bytes(), resp.Header.Get("Content-Encoding"))
		var respBodyStr string
		if isSSE {
			respBodyStr = reassembleSSE(respBody)
		} else {
			respBodyStr = truncateStr(string(respBody), maxBodyCapture)
		}

		action := "direct"
		p.stats.Direct.Add(1)

		// Extract conversation fields.
		userPrompt := extractUserPrompt([]byte(reqBodyStr))
		var aiResponse string
		if isSSE {
			aiResponse = truncateStr(respBodyStr, 4000)
		} else {
			aiResponse = extractAIResponse([]byte(respBodyStr))
		}
		isConv := isConversationPath(req.URL.Path) && userPrompt != ""
		inputTok, outputTok, totalTok := extractTokenUsage(respBody)

		slog.Debug("mitm_capture", "host", host, "method", req.Method,
			"status", resp.StatusCode, "reqBodyLen", len(reqBodyStr), "respBodyLen", len(respBodyStr))

		p.reqLog.Add(RequestEntry{
			Timestamp:       time.Now(),
			Host:            host,
			Method:          req.Method,
			Path:            req.URL.Path,
			Action:          action,
			Provider:        provider,
			StatusCode:      resp.StatusCode,
			DurationMs:      durationMs,
			TTFBMs:          ttfbMs,
			BytesIn:         compressedSize,
			Verdict:         verdict,
			Detection:       detection,
			MatchedRules:    matchedRules,
			RequestID:       requestID,
			Model:           model,
			RequestBody:     reqBodyStr,
			ResponseBody:    respBodyStr,
			Streaming:       isSSE,
			UserPrompt:      userPrompt,
			AIResponse:      aiResponse,
			IsConversation:  isConv,
			InputTokens:     inputTok,
			OutputTokens:    outputTok,
			TotalTokens:     totalTok,
			FullURL:         fullURL,
			QueryParams:     qp,
			RequestHeaders:  reqHeaders,
			ResponseHeaders: respHeaders,
			HTTPVersion:     resp.Proto,
			RemoteAddr:      remoteAddr,
			TLSVersion:      tlsVer,
			TLSCipher:       tlsCipher,
			ReqHeaderSize:   reqHdrSize,
			ReqBodySize:     reqBodySize,
			RespHeaderSize:  respHdrSize,
			RespBodySize:    int64(len(respBody)),
		})
		p.providers.Track(host, false)
		p.timeline.Record()
		p.reportUsageAsync(RequestEntry{
			Host: host, Provider: provider, Model: model, Path: req.URL.Path,
			StatusCode: resp.StatusCode, DurationMs: durationMs,
			InputTokens: inputTok, OutputTokens: outputTok, TotalTokens: totalTok,
			UserPrompt: userPrompt, AIResponse: aiResponse, Streaming: isSSE,
		})
	}
}

// handleConnectTunnel does a plain opaque TCP tunnel (no TLS inspection).
func (p *Proxy) handleConnectTunnel(w http.ResponseWriter, r *http.Request, host, provider string) {
	var targetAddr string
	if aiHosts[host] {
		targetAddr = r.Host
		if !strings.Contains(targetAddr, ":") {
			targetAddr += ":443"
		}
		p.stats.Direct.Add(1)
		p.reqLog.Add(RequestEntry{Timestamp: time.Now(), Host: host, Method: "CONNECT", Action: "direct", Provider: provider})
		p.providers.Track(host, false)
		p.timeline.Record()
		slog.Debug("connect_direct_ai", "host", host)
	} else {
		targetAddr = r.Host
		if !strings.Contains(targetAddr, ":") {
			targetAddr += ":443"
		}
		p.stats.Direct.Add(1)
		p.reqLog.Add(RequestEntry{Timestamp: time.Now(), Host: host, Method: "CONNECT", Action: "direct"})
		slog.Debug("connect_direct", "host", host)
	}

	dest, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		p.stats.Errors.Add(1)
		if provider != "" {
			p.providers.Track(host, true)
		}
		http.Error(w, "gateway unreachable", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		dest.Close()
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}

	// Hijack BEFORE writing the response so Go doesn't inject extra headers
	// (Date, Content-Length) into the CONNECT reply — some clients misread
	// those as body and corrupt the tunnel. Mirrors handleConnectMITM.
	client, bufrw, err := hj.Hijack()
	if err != nil {
		dest.Close()
		return
	}
	if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		client.Close()
		dest.Close()
		return
	}
	if err := bufrw.Flush(); err != nil {
		client.Close()
		dest.Close()
		return
	}

	go transfer(dest, client)
	go transfer(client, dest)
}

// handleHTTP handles plain HTTP (non-CONNECT) requests. For AI hosts,
// it rewrites the destination and injects auth headers.
func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	provider := aiProviders[host]
	isAI := aiHosts[host]

	// Always forward directly to the real upstream (visibility mode).
	if r.URL.Host == "" {
		r.URL.Host = r.Host
	}
	if r.URL.Scheme == "" {
		r.URL.Scheme = "http"
	}
	p.stats.Direct.Add(1)

	// Track provider + timeline for AI hosts.
	if isAI {
		p.providers.Track(host, false)
		p.timeline.Record()
	}

	// Capture request headers + body for AI requests.
	var reqHeaders map[string]string
	var reqHdrSize, reqBodySize int64
	var reqBodyStr, reqBodyFull, model string
	var qp map[string]string
	fullURL := r.URL.String()

	if isAI {
		reqHeaders = captureHeaders(r.Header)
		reqHdrSize = headerSize(r.Header)
		qp = parseQueryParams(r.URL.RequestURI())
		if r.Body != nil && r.Method != http.MethodGet {
			reqBytes, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil {
				slog.Warn("http_read_body_error", "host", host, "err", err, "bytes_read", len(reqBytes))
			}
			reqBodySize = int64(len(reqBytes))
			reqBodyStr = truncateStr(string(reqBytes), maxBodyCapture)
			reqBodyFull = string(reqBytes) // full body for DLP — display uses the truncated copy
			r.Body = io.NopCloser(bytes.NewReader(reqBytes))
			r.ContentLength = int64(len(reqBytes))
			r.TransferEncoding = nil
			r.Header.Del("Transfer-Encoding")
			r.Header.Del("Expect")
			model = extractModel(reqBytes)
		}
	}

	// --- Enforcement: evaluate policies before forwarding ---
	if enf := p.enforcer.Load(); isAI && enf != nil {
		if v := enf.EvaluateProvider(host, provider, model, r.URL.Path); v != nil {
			p.stats.Blocked.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-WCF-Blocked", "true")
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]string{
				"error": v.Reason, "rule": v.Rule, "type": "policy_block",
			})
			p.reqLog.Add(RequestEntry{
				Timestamp: time.Now(), Host: host, Method: r.Method,
				Path: r.URL.Path, Action: "blocked", Provider: provider,
				Model: model, StatusCode: 403, Verdict: "block", Detection: v.Label,
				MatchedRules: []string{v.Rule},
			})
			return
		}
		if v := enf.EvaluateContent(reqBodyFull); v != nil {
			p.stats.Blocked.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-WCF-Blocked", "true")
			w.WriteHeader(403)
			json.NewEncoder(w).Encode(map[string]string{
				"error": v.Reason, "rule": v.Rule, "type": "content_block",
			})
			p.reqLog.Add(RequestEntry{
				Timestamp: time.Now(), Host: host, Method: r.Method,
				Path: r.URL.Path, Action: "blocked", Provider: provider,
				Model: model, StatusCode: 403, Verdict: "block",
				Detection: v.Label + " (" + v.Redact + ")", MatchedRules: []string{v.Rule},
			})
			return
		}
	}

	r.RequestURI = ""
	start := time.Now()
	resp, err := directTransport.RoundTrip(r)
	if err != nil {
		p.stats.Errors.Add(1)
		if isAI {
			p.providers.Track(host, true)
		}
		p.reqLog.Add(RequestEntry{
			Timestamp: time.Now(), Host: host, Method: r.Method,
			Path: r.URL.Path, Action: "direct", Provider: provider,
		})
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	ttfbMs := time.Since(start).Milliseconds()

	// Extract gateway verdict headers before forwarding (present when enforcement mode is active).
	verdict := resp.Header.Get("X-AIFW-Verdict")
	detection := resp.Header.Get("X-AIFW-Detection")
	requestID := resp.Header.Get("X-AIFW-Request-Id")
	var matchedRules []string
	if mr := resp.Header.Get("X-AIFW-Matched-Rules"); mr != "" {
		matchedRules = strings.Split(mr, ",")
	}
	if verdict != "" {
		resp.Header.Del("X-AIFW-Verdict")
		resp.Header.Del("X-AIFW-Detection")
		resp.Header.Del("X-AIFW-Matched-Rules")
		resp.Header.Del("X-AIFW-Request-Id")
	}

	// Capture response headers + body for AI requests.
	var respHeaders map[string]string
	var respHdrSize int64
	if isAI {
		respHeaders = captureHeaders(resp.Header)
		respHdrSize = headerSize(resp.Header)
	}

	ct := resp.Header.Get("Content-Type")
	isSSE := strings.HasPrefix(ct, "text/event-stream")
	var respCapture bytes.Buffer
	var bodyReader io.Reader = resp.Body
	if isAI {
		bodyReader = io.TeeReader(resp.Body, &limitWriter{w: &respCapture, n: maxBodyCapture})
	}

	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, bodyReader)
	durationMs := time.Since(start).Milliseconds()

	// Build response body string.
	var respBodyStr string
	var respBodySize int64
	var respBodyRaw []byte // decompressed body with SSE framing intact (for token usage)
	compressedSize := int64(respCapture.Len())
	if isAI {
		respBodyRaw = decompressBody(respCapture.Bytes(), resp.Header.Get("Content-Encoding"))
		respBodySize = int64(len(respBodyRaw))
		if isSSE {
			respBodyStr = reassembleSSE(respBodyRaw)
		} else {
			respBodyStr = truncateStr(string(respBodyRaw), maxBodyCapture)
		}
	}

	// TLS info from upstream.
	var tlsVer, tlsCipher string
	if resp.TLS != nil {
		tlsVer = tlsVersionName(resp.TLS.Version)
		tlsCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
	}

	// Extract conversation fields.
	userPrompt := extractUserPrompt([]byte(reqBodyStr))
	var aiResponse string
	if isSSE {
		aiResponse = truncateStr(respBodyStr, 4000)
	} else {
		aiResponse = extractAIResponse([]byte(respBodyStr))
	}
	isConv := isConversationPath(r.URL.Path) && userPrompt != ""
	// Use the raw body (SSE framing intact); respBodyStr has had "data:" lines stripped.
	inputTok, outputTok, totalTok := extractTokenUsage(respBodyRaw)

	action := "direct"
	p.reqLog.Add(RequestEntry{
		Timestamp:       time.Now(),
		Host:            host,
		Method:          r.Method,
		Path:            r.URL.Path,
		Action:          action,
		Provider:        provider,
		StatusCode:      resp.StatusCode,
		DurationMs:      durationMs,
		TTFBMs:          ttfbMs,
		BytesIn:         compressedSize,
		Verdict:         verdict,
		Detection:       detection,
		MatchedRules:    matchedRules,
		RequestID:       requestID,
		Model:           model,
		RequestBody:     reqBodyStr,
		ResponseBody:    respBodyStr,
		Streaming:       isSSE,
		UserPrompt:      userPrompt,
		AIResponse:      aiResponse,
		IsConversation:  isConv,
		InputTokens:     inputTok,
		OutputTokens:    outputTok,
		TotalTokens:     totalTok,
		FullURL:         fullURL,
		QueryParams:     qp,
		RequestHeaders:  reqHeaders,
		ResponseHeaders: respHeaders,
		HTTPVersion:     resp.Proto,
		TLSVersion:      tlsVer,
		TLSCipher:       tlsCipher,
		ReqHeaderSize:   reqHdrSize,
		ReqBodySize:     reqBodySize,
		RespHeaderSize:  respHdrSize,
		RespBodySize:    respBodySize,
	})
	if isAI {
		p.reportUsageAsync(RequestEntry{
			Host: host, Provider: provider, Model: model, Path: r.URL.Path,
			StatusCode: resp.StatusCode, DurationMs: durationMs,
			InputTokens: inputTok, OutputTokens: outputTok, TotalTokens: totalTok,
			UserPrompt: userPrompt, AIResponse: aiResponse, Streaming: isSSE,
		})
	}
}

// transfer copies data between two connections and closes dst when done.
func transfer(dst, src net.Conn) {
	defer dst.Close()
	io.Copy(dst, src)
}

// peekedConn wraps a net.Conn, draining buffered bytes from r before
// reading from the underlying connection. Handles the case where
// Hijack's bufio.Reader already consumed bytes from the socket
// (e.g. a pipelined TLS ClientHello).
type peekedConn struct {
	net.Conn
	r io.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// hostOnly strips the port from a host:port string.
func hostOnly(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// portOf extracts the port from a host:port, returning def if none.
func portOf(addr, def string) string {
	_, p, err := net.SplitHostPort(addr)
	if err != nil || p == "" {
		return def
	}
	return p
}

// readCloser wraps a Reader with a separate Closer.
type readCloser struct {
	io.Reader
	io.Closer
}

// limitWriter writes up to n bytes, silently discarding the rest.
type limitWriter struct {
	w io.Writer
	n int
}

func (lw *limitWriter) Write(p []byte) (int, error) {
	total := len(p)
	if lw.n <= 0 {
		return total, nil // discard
	}
	if len(p) > lw.n {
		p = p[:lw.n]
	}
	n, err := lw.w.Write(p)
	lw.n -= n
	if err != nil {
		return n, err
	}
	// Report the full input length: overflow is intentionally discarded, and
	// io.Writer requires n == len(p) on success (else callers see ErrShortWrite).
	return total, nil
}

// extractModel pulls the "model" field from a JSON request body.
func extractModel(body []byte) string {
	var m struct {
		Model string `json:"model"`
	}
	if json.Unmarshal(body, &m) == nil {
		return m.Model
	}
	return ""
}

// extractUserPrompt pulls the last user message from a chat-style request body.
// Handles Anthropic/OpenAI/Grok messages[], and Gemini contents[].parts[] formats.
func extractUserPrompt(body []byte) string {
	// Try messages[] format (Anthropic, OpenAI, Grok, Mistral, OpenRouter, Perplexity).
	var req struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &req) == nil && len(req.Messages) > 0 {
		for i := len(req.Messages) - 1; i >= 0; i-- {
			if req.Messages[i].Role != "user" {
				continue
			}
			raw := req.Messages[i].Content
			var s string
			if json.Unmarshal(raw, &s) == nil {
				if !strings.HasPrefix(strings.TrimSpace(s), "<system-reminder>") {
					return truncateStr(s, 2000)
				}
				continue
			}
			var parts []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}
			if json.Unmarshal(raw, &parts) == nil {
				for j := len(parts) - 1; j >= 0; j-- {
					p := parts[j]
					if p.Type == "text" && p.Text != "" && !strings.HasPrefix(strings.TrimSpace(p.Text), "<system-reminder>") {
						return truncateStr(p.Text, 2000)
					}
				}
			}
			return ""
		}
	}

	// Try Gemini contents[] format: {contents: [{role:"user", parts:[{text:"..."}]}]}
	var gem struct {
		Contents []struct {
			Role  string `json:"role"`
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"contents"`
	}
	if json.Unmarshal(body, &gem) == nil && len(gem.Contents) > 0 {
		for i := len(gem.Contents) - 1; i >= 0; i-- {
			if gem.Contents[i].Role != "user" {
				continue
			}
			for j := len(gem.Contents[i].Parts) - 1; j >= 0; j-- {
				if t := gem.Contents[i].Parts[j].Text; t != "" {
					return truncateStr(t, 2000)
				}
			}
		}
	}

	// xAI /v1/responses format: {input: "..." } or {input: [{role:"user", content:"..."}]}
	var xaiStr struct {
		Input string `json:"input"`
	}
	if json.Unmarshal(body, &xaiStr) == nil && xaiStr.Input != "" {
		return truncateStr(xaiStr.Input, 2000)
	}
	var xaiArr struct {
		Input []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"input"`
	}
	if json.Unmarshal(body, &xaiArr) == nil && len(xaiArr.Input) > 0 {
		for i := len(xaiArr.Input) - 1; i >= 0; i-- {
			if xaiArr.Input[i].Role == "user" && xaiArr.Input[i].Content != "" {
				return truncateStr(xaiArr.Input[i].Content, 2000)
			}
		}
	}

	return ""
}

// extractAIResponse pulls assistant text from a non-streaming response body.
// Handles Anthropic (content[].text), OpenAI (choices[].message.content),
// and Gemini (candidates[].content.parts[].text) formats.
func extractAIResponse(body []byte) string {
	// Anthropic format: {content: [{type:"text", text:"..."}]}
	var ant struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(body, &ant) == nil && len(ant.Content) > 0 {
		var sb strings.Builder
		for _, c := range ant.Content {
			if c.Type == "text" {
				sb.WriteString(c.Text)
			}
		}
		if sb.Len() > 0 {
			return truncateStr(sb.String(), 4000)
		}
	}
	// OpenAI format: {choices: [{message: {content:"..."}}]}
	var oai struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &oai) == nil && len(oai.Choices) > 0 && oai.Choices[0].Message.Content != "" {
		return truncateStr(oai.Choices[0].Message.Content, 4000)
	}
	// Gemini format: {candidates: [{content: {parts: [{text:"..."}]}}]}
	var gem struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if json.Unmarshal(body, &gem) == nil && len(gem.Candidates) > 0 {
		var sb strings.Builder
		for _, p := range gem.Candidates[0].Content.Parts {
			sb.WriteString(p.Text)
		}
		if sb.Len() > 0 {
			return truncateStr(sb.String(), 4000)
		}
	}
	// xAI /v1/responses format: {output: [{type:"message", content:[{type:"output_text", text:"..."}]}]}
	var xai struct {
		Output []struct {
			Type    string `json:"type"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if json.Unmarshal(body, &xai) == nil && len(xai.Output) > 0 {
		var sb strings.Builder
		for _, o := range xai.Output {
			if o.Type != "message" {
				continue
			}
			for _, c := range o.Content {
				if c.Text != "" {
					sb.WriteString(c.Text)
				}
			}
		}
		if sb.Len() > 0 {
			return truncateStr(sb.String(), 4000)
		}
	}
	return ""
}

// extractTokenUsage pulls token counts from an API response body.
// Handles Anthropic (usage.input_tokens), OpenAI (usage.prompt_tokens),
// and Gemini (usageMetadata.promptTokenCount) formats.
// For SSE streams, scans individual data: lines for the usage event.
func extractTokenUsage(body []byte) (input, output, total int) {
	// Try parsing as a single JSON object first (non-streaming).
	if in, out, tot := parseTokenUsageJSON(body); tot > 0 {
		return in, out, tot
	}
	// For SSE streams, scan data: lines for usage (typically in the final events).
	if bytes.Contains(body, []byte("data: ")) {
		scanner := bufio.NewScanner(bytes.NewReader(body))
		scanner.Buffer(make([]byte, 0, 64*1024), 256*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			payload := []byte(line[6:])
			if in, out, tot := parseTokenUsageJSON(payload); tot > 0 {
				input, output, total = in, out, tot // keep last (final event has cumulative usage)
			}
		}
	}
	return input, output, total
}

func parseTokenUsageJSON(body []byte) (input, output, total int) {
	// Anthropic: {usage: {input_tokens, output_tokens}}
	var ant struct {
		Usage struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(body, &ant) == nil && (ant.Usage.InputTokens > 0 || ant.Usage.OutputTokens > 0) {
		return ant.Usage.InputTokens, ant.Usage.OutputTokens, ant.Usage.InputTokens + ant.Usage.OutputTokens
	}
	// OpenAI/Grok/Mistral/OpenRouter: {usage: {prompt_tokens, completion_tokens, total_tokens}}
	var oai struct {
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			TotalTokens      int `json:"total_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(body, &oai) == nil && (oai.Usage.PromptTokens > 0 || oai.Usage.CompletionTokens > 0) {
		total = oai.Usage.TotalTokens
		if total == 0 {
			total = oai.Usage.PromptTokens + oai.Usage.CompletionTokens
		}
		return oai.Usage.PromptTokens, oai.Usage.CompletionTokens, total
	}
	// Gemini: {usageMetadata: {promptTokenCount, candidatesTokenCount, totalTokenCount}}
	var gem struct {
		UsageMetadata struct {
			PromptTokenCount     int `json:"promptTokenCount"`
			CandidatesTokenCount int `json:"candidatesTokenCount"`
			TotalTokenCount      int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
	}
	if json.Unmarshal(body, &gem) == nil && (gem.UsageMetadata.PromptTokenCount > 0 || gem.UsageMetadata.CandidatesTokenCount > 0) {
		total = gem.UsageMetadata.TotalTokenCount
		if total == 0 {
			total = gem.UsageMetadata.PromptTokenCount + gem.UsageMetadata.CandidatesTokenCount
		}
		return gem.UsageMetadata.PromptTokenCount, gem.UsageMetadata.CandidatesTokenCount, total
	}
	return 0, 0, 0
}

// isConversationPath returns true if the request path looks like a chat/completion endpoint.
func isConversationPath(path string) bool {
	return strings.Contains(path, "/messages") ||
		strings.Contains(path, "/chat/completions") ||
		strings.Contains(path, "/generate")
}

// decompressBody handles gzip/deflate Content-Encoding.
func decompressBody(data []byte, encoding string) []byte {
	switch strings.ToLower(encoding) {
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return data
		}
		defer r.Close()
		out, _ := io.ReadAll(io.LimitReader(r, maxBodyCapture))
		return out
	case "deflate":
		r := flate.NewReader(bytes.NewReader(data))
		defer r.Close()
		out, _ := io.ReadAll(io.LimitReader(r, maxBodyCapture))
		return out
	}
	return data
}

// reassembleSSE extracts content text from Server-Sent Events (streaming
// AI responses). It handles both OpenAI and Anthropic SSE formats.
func reassembleSSE(data []byte) string {
	var sb strings.Builder
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 256*1024), 256*1024) // SSE events can be large
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		payload := line[6:]
		if payload == "[DONE]" {
			break
		}
		// Try OpenAI format: choices[0].delta.content
		var oai struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(payload), &oai) == nil && len(oai.Choices) > 0 {
			sb.WriteString(oai.Choices[0].Delta.Content)
			continue
		}
		// Try Anthropic format: content_block_delta.delta.text
		var ant struct {
			Type  string `json:"type"`
			Delta struct {
				Text string `json:"text"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(payload), &ant) == nil && ant.Type == "content_block_delta" {
			sb.WriteString(ant.Delta.Text)
			continue
		}
		// Try Gemini format: candidates[0].content.parts[0].text
		var gem struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if json.Unmarshal([]byte(payload), &gem) == nil && len(gem.Candidates) > 0 {
			for _, p := range gem.Candidates[0].Content.Parts {
				sb.WriteString(p.Text)
			}
			continue
		}
	}
	return truncateStr(sb.String(), maxBodyCapture)
}

// truncateStr caps a string to n bytes.
func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// sensitiveHeaders are masked to show presence without exposing values.
var sensitiveHeaders = map[string]bool{
	"authorization":       true,
	"x-api-key":           true,
	"api-key":             true,
	"cookie":              true,
	"set-cookie":          true,
	"x-wcf-auth-token":    true,
	"proxy-authorization": true,
}

// captureHeaders flattens http.Header into a map, masking sensitive values.
func captureHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		val := strings.Join(vs, ", ")
		if sensitiveHeaders[strings.ToLower(k)] {
			if len(val) > 8 {
				out[k] = val[:4] + "..." + strings.Repeat("*", 4)
			} else {
				out[k] = strings.Repeat("*", len(val))
			}
		} else {
			out[k] = val
		}
	}
	return out
}

// headerSize estimates the byte size of HTTP headers.
func headerSize(h http.Header) int64 {
	var n int64
	for k, vs := range h {
		for _, v := range vs {
			n += int64(len(k) + len(v) + 4) // "Key: Value\r\n"
		}
	}
	return n
}

// parseQueryParams extracts query parameters from a URL path.
func parseQueryParams(rawURL string) map[string]string {
	idx := strings.IndexByte(rawURL, '?')
	if idx < 0 {
		return nil
	}
	out := make(map[string]string)
	for _, pair := range strings.Split(rawURL[idx+1:], "&") {
		k, v, _ := strings.Cut(pair, "=")
		out[k] = v
	}
	return out
}

// tlsVersionName returns a human-readable TLS version string.
func tlsVersionName(v uint16) string {
	switch v {
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	default:
		return ""
	}
}
