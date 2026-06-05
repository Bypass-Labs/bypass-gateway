// proxy.go — local HTTP proxy that intercepts AI-bound traffic.
package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Known AI API hostnames whose traffic should be routed through the gateway.
var aiHosts = map[string]bool{
	"api.openai.com":                        true,
	"api.anthropic.com":                     true,
	"generativelanguage.googleapis.com":     true,
	"api.cohere.ai":                         true,
	"api.mistral.ai":                        true,
	"api.groq.com":                          true,
}

// Proxy is a local HTTP proxy that intercepts AI-bound requests and
// rewrites them to go through the WCF gateway.
type Proxy struct {
	cfg     *Config
	server  *http.Server
	stats   ProxyStats
	reqLog  RequestLog
	started time.Time
}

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
	Timestamp time.Time `json:"timestamp"`
	Host      string    `json:"host"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Action    string    `json:"action"` // "proxied", "direct", "blocked", "error"
}

const maxRequestLog = 50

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

// NewProxy creates a new local proxy bound to cfg.ProxyAddr.
func NewProxy(cfg *Config) *Proxy {
	p := &Proxy{cfg: cfg, started: time.Now()}
	p.server = &http.Server{
		Addr:              cfg.ProxyAddr,
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return p
}

// Uptime returns how long the proxy has been running.
func (p *Proxy) Uptime() time.Duration { return time.Since(p.started) }

// RecentRequests returns up to n most recent request log entries.
func (p *Proxy) RecentRequests(n int) []RequestEntry { return p.reqLog.Recent(n) }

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

// ServeHTTP handles both CONNECT tunnels and plain HTTP requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// handleConnect handles HTTPS CONNECT tunnels. For AI hosts, it tunnels
// through the gateway; for others, it connects directly.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)

	var targetAddr string
	if aiHosts[host] && p.cfg.Enrolled() && p.cfg.TenantURL != "" {
		// Route through the gateway — strip scheme, use gateway host.
		gwHost := hostOnly(strings.TrimPrefix(strings.TrimPrefix(p.cfg.TenantURL, "https://"), "http://"))
		port := portOf(r.Host, "443")
		targetAddr = gwHost + ":" + port
		p.stats.Proxied.Add(1)
		p.reqLog.Add(RequestEntry{Timestamp: time.Now(), Host: host, Method: "CONNECT", Action: "proxied"})
		slog.Debug("connect_proxied", "host", host, "via", targetAddr)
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
		http.Error(w, "gateway unreachable", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		dest.Close()
		http.Error(w, "hijack not supported", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusOK)
	client, _, err := hj.Hijack()
	if err != nil {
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

	if aiHosts[host] && p.cfg.Enrolled() && p.cfg.TenantURL != "" {
		// Rewrite to gateway.
		r.URL.Host = strings.TrimPrefix(strings.TrimPrefix(p.cfg.TenantURL, "https://"), "http://")
		r.URL.Scheme = "https"
		r.Header.Set("X-WCF-App-ID", p.cfg.AppID)
		if p.cfg.AuthToken != "" {
			r.Header.Set("X-WCF-Auth-Token", p.cfg.AuthToken)
		}
		r.Header.Set("X-WCF-Original-Host", host)
		p.stats.Proxied.Add(1)
		p.reqLog.Add(RequestEntry{Timestamp: time.Now(), Host: host, Method: r.Method, Path: r.URL.Path, Action: "proxied"})
		slog.Debug("http_proxied", "host", host, "via", r.URL.Host)
	} else {
		if r.URL.Host == "" {
			r.URL.Host = r.Host
		}
		if r.URL.Scheme == "" {
			r.URL.Scheme = "http"
		}
		p.stats.Direct.Add(1)
		p.reqLog.Add(RequestEntry{Timestamp: time.Now(), Host: host, Method: r.Method, Path: r.URL.Path, Action: "direct"})
	}

	// Remove hop-by-hop headers.
	r.RequestURI = ""
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		p.stats.Errors.Add(1)
		http.Error(w, "upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// transfer copies data between two connections and closes dst when done.
func transfer(dst, src net.Conn) {
	defer dst.Close()
	io.Copy(dst, src)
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
