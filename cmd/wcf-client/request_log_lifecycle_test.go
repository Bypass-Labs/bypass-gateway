package main

import (
	"bufio"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestRequestLogBeginAndCompleteReplaceInFlightEntry(t *testing.T) {
	var log RequestLog
	started := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	handle := log.Begin(RequestEntry{
		Timestamp: started, Host: "claude.ai", Method: http.MethodPost,
		Path: "/api/chat/completion", Action: "pending", RequestID: "request-1",
	})
	if handle == "" {
		t.Fatal("Begin returned an empty handle")
	}
	pending := log.Recent(10)
	if len(pending) != 1 || pending[0].Action != "pending" || pending[0].RequestID != "request-1" {
		t.Fatalf("pending entries = %+v", pending)
	}
	encoded, err := json.Marshal(pending[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), handle) || strings.Contains(string(encoded), "logHandle") {
		t.Fatalf("private log handle leaked into JSON: %s", encoded)
	}

	log.Complete(handle, RequestEntry{
		Timestamp: started, Host: "claude.ai", Method: http.MethodPost,
		Path: "/api/chat/completion", Action: "direct", StatusCode: http.StatusOK, RequestID: "request-1",
	})
	completed := log.Recent(10)
	if len(completed) != 1 || completed[0].Action != "direct" || completed[0].StatusCode != http.StatusOK || !completed[0].Timestamp.Equal(started) {
		t.Fatalf("completed entries = %+v", completed)
	}
}

func TestHandleHTTPPublishesRequestBeforeStreamingBodyCompletes(t *testing.T) {
	headersSent := make(chan struct{})
	releaseBody := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(headersSent)
		<-releaseBody
		_, _ = io.WriteString(w, "data: {\"delta\":{\"text\":\"done\"}}\n\n")
	}))
	defer upstream.Close()

	cfg := &Config{path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	req := httptest.NewRequest(http.MethodPost, upstream.URL+"/api/chat/completion", strings.NewReader(`{"prompt":"hello"}`))
	req.Host = "claude.ai"
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		proxy.handleHTTP(recorder, req)
		close(done)
	}()

	select {
	case <-headersSent:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not send response headers")
	}
	deadline := time.Now().Add(2 * time.Second)
	var pending RequestEntry
	for time.Now().Before(deadline) {
		entries := proxy.RecentRequests(10)
		if len(entries) == 1 && entries[0].Action == "pending" {
			pending = entries[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pending.Action != "pending" || pending.RequestID == "" || pending.UserPrompt != "hello" {
		close(releaseBody)
		t.Fatalf("in-flight request was not visible: %+v", proxy.RecentRequests(10))
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.Direct != 0 || snapshot.Proxied != 0 || snapshot.Blocked != 0 || snapshot.Errors != 0 {
		close(releaseBody)
		t.Fatalf("in-flight log entry changed completed-request counters: %+v", snapshot)
	}
	if providers := proxy.providers.Breakdown(); len(providers) != 1 || providers[0].Requests != 1 {
		close(releaseBody)
		t.Fatalf("in-flight request was counted more than once: %+v", providers)
	}

	close(releaseBody)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not complete the streamed response")
	}
	entries := proxy.RecentRequests(10)
	if len(entries) != 1 || entries[0].Action != "direct" || entries[0].StatusCode != http.StatusOK || entries[0].RequestID != pending.RequestID {
		t.Fatalf("final request log = %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.Direct != 1 || snapshot.Proxied != 0 || snapshot.Blocked != 0 || snapshot.Errors != 0 {
		t.Fatalf("final request counters = %+v", snapshot)
	}
	if providers := proxy.providers.Breakdown(); len(providers) != 1 || providers[0].Requests != 1 {
		t.Fatalf("completed request was counted more than once: %+v", providers)
	}
}

func TestHandleHTTPUpstreamErrorFinalizesOneCountedRequest(t *testing.T) {
	cfg := &Config{path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:1/api/chat/completion", strings.NewReader(`{"prompt":"hello"}`))
	req.Host = "claude.ai"
	recorder := httptest.NewRecorder()
	proxy.handleHTTP(recorder, req)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
	entries := proxy.RecentRequests(10)
	if len(entries) != 1 || entries[0].Action != "error" || entries[0].RequestID == "" {
		t.Fatalf("upstream error log = %+v", entries)
	}
	providers := proxy.providers.Breakdown()
	if len(providers) != 1 || providers[0].Requests != 1 || providers[0].Errors != 1 {
		t.Fatalf("upstream error provider counts = %+v", providers)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.Errors != 1 {
		t.Fatalf("upstream error counters = %+v", snapshot)
	}
}

func TestOpaqueCONNECTPublishesPendingThenFinalizesOneSuccessfulRequest(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := upstream.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	req := httptest.NewRequest(http.MethodConnect, "http://claude.ai", nil)
	req.Host = upstream.Addr().String()
	writer := newGatedHijackWriter()
	defer writer.close()
	statusLine := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(writer.clientConn).ReadString('\n')
		statusLine <- line
	}()

	done := make(chan struct{})
	go func() {
		proxy.handleConnectTunnel(writer, req, "claude.ai", "Claude", nil, "", "bundle-1", nil)
		close(done)
	}()
	select {
	case <-writer.hijackStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT did not reach the hijack stage")
	}

	pending := proxy.RecentRequests(10)
	if len(pending) != 1 || pending[0].Action != "pending" || pending[0].RequestID == "" || pending[0].BundleVersion != "bundle-1" {
		t.Fatalf("pending CONNECT log = %+v", pending)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.Direct != 0 || snapshot.Errors != 0 {
		t.Fatalf("pending CONNECT changed completed-request counters: %+v", snapshot)
	}
	if providers := proxy.ProviderBreakdown(); len(providers) != 1 || providers[0].Requests != 1 || providers[0].Errors != 0 {
		t.Fatalf("pending CONNECT provider counts = %+v", providers)
	}
	if count := timelineRequestCount(proxy); count != 1 {
		t.Fatalf("pending CONNECT timeline count = %d, want 1", count)
	}

	writer.release()
	select {
	case line := <-statusLine:
		if !strings.Contains(line, " 200 ") {
			t.Fatalf("CONNECT status line = %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT response was not written")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("CONNECT handler did not return")
	}

	completed := proxy.RecentRequests(10)
	if len(completed) != 1 || completed[0].Action != "direct" || completed[0].StatusCode != http.StatusOK || completed[0].RequestID != pending[0].RequestID {
		t.Fatalf("completed CONNECT log = %+v", completed)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.Direct != 1 || snapshot.Errors != 0 {
		t.Fatalf("completed CONNECT counters = %+v", snapshot)
	}
	if providers := proxy.ProviderBreakdown(); len(providers) != 1 || providers[0].Requests != 1 || providers[0].Errors != 0 {
		t.Fatalf("completed CONNECT provider counts = %+v", providers)
	}
	if count := timelineRequestCount(proxy); count != 1 {
		t.Fatalf("completed CONNECT timeline count = %d, want 1", count)
	}

	select {
	case conn := <-accepted:
		conn.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not accept CONNECT dial")
	}
}

func TestOpaqueCONNECTDialFailureFinalizesOneErrorRequest(t *testing.T) {
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := reserved.Addr().String()
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}

	proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, nil)
	req := httptest.NewRequest(http.MethodConnect, "http://claude.ai", nil)
	req.Host = target
	recorder := httptest.NewRecorder()
	proxy.handleConnectTunnel(recorder, req, "claude.ai", "Claude", nil, "", "bundle-1", nil)

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
	entries := proxy.RecentRequests(10)
	if len(entries) != 1 || entries[0].Action != "error" || entries[0].StatusCode != http.StatusBadGateway || entries[0].RequestID == "" || entries[0].BundleVersion != "bundle-1" {
		t.Fatalf("failed CONNECT log = %+v", entries)
	}
	if snapshot := proxy.stats.Snapshot(); snapshot.Direct != 0 || snapshot.Errors != 1 {
		t.Fatalf("failed CONNECT counters = %+v", snapshot)
	}
	if providers := proxy.ProviderBreakdown(); len(providers) != 1 || providers[0].Requests != 1 || providers[0].Errors != 1 {
		t.Fatalf("failed CONNECT provider counts = %+v", providers)
	}
	if count := timelineRequestCount(proxy); count != 1 {
		t.Fatalf("failed CONNECT timeline count = %d, want 1", count)
	}
}

type gatedHijackWriter struct {
	header        http.Header
	proxyConn     net.Conn
	clientConn    net.Conn
	hijackStarted chan struct{}
	releaseHijack chan struct{}
	releaseOnce   sync.Once
}

func newGatedHijackWriter() *gatedHijackWriter {
	proxyConn, clientConn := net.Pipe()
	return &gatedHijackWriter{
		header: http.Header{}, proxyConn: proxyConn, clientConn: clientConn,
		hijackStarted: make(chan struct{}), releaseHijack: make(chan struct{}),
	}
}

func (w *gatedHijackWriter) Header() http.Header { return w.header }

func (w *gatedHijackWriter) Write(body []byte) (int, error) { return len(body), nil }

func (w *gatedHijackWriter) WriteHeader(int) {}

func (w *gatedHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	close(w.hijackStarted)
	<-w.releaseHijack
	return w.proxyConn, bufio.NewReadWriter(bufio.NewReader(w.proxyConn), bufio.NewWriter(w.proxyConn)), nil
}

func (w *gatedHijackWriter) release() {
	w.releaseOnce.Do(func() { close(w.releaseHijack) })
}

func (w *gatedHijackWriter) close() {
	w.release()
	w.proxyConn.Close()
	w.clientConn.Close()
}

func timelineRequestCount(proxy *Proxy) int64 {
	var total int64
	for _, bucket := range proxy.TimelineBuckets() {
		total += bucket.Count
	}
	return total
}

func TestMITMPreRequestFailuresAppearInRecentRequests(t *testing.T) {
	t.Run("leaf certificate", func(t *testing.T) {
		ca, err := LoadOrCreateCA(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		// Force x509.CreateCertificate to reject the parent key mismatch without
		// replacing process-wide crypto randomness.
		ca.caKey.Curve = elliptic.P384()
		if _, err := ca.LeafCert("claude.ai"); err == nil {
			t.Fatal("invalid signing parent unexpectedly minted a leaf certificate")
		}
		proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, ca)
		server := httptest.NewServer(proxy)
		defer server.Close()

		client := mitmFailureTestClient(t, server.URL, x509.NewCertPool())
		if response, err := client.Get("https://claude.ai/"); err == nil {
			response.Body.Close()
			t.Fatal("request unexpectedly completed with an invalid interception CA")
		}
		assertMITMTransportEntry(t, proxy, "TLS interception certificate could not be created")
	})

	t.Run("client TLS trust", func(t *testing.T) {
		ca, err := LoadOrCreateCA(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, ca)
		server := httptest.NewServer(proxy)
		defer server.Close()

		client := mitmFailureTestClient(t, server.URL, x509.NewCertPool())
		if response, err := client.Get("https://claude.ai/"); err == nil {
			response.Body.Close()
			t.Fatal("request unexpectedly trusted the interception CA")
		}
		assertMITMTransportEntry(t, proxy, "Client TLS handshake failed; verify WCF CA trust and restart the application")
	})

	t.Run("invalid inner request", func(t *testing.T) {
		ca, err := LoadOrCreateCA(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, ca)
		server := httptest.NewServer(proxy)
		defer server.Close()

		tlsConn := openTrustedMITMTunnel(t, server.URL, ca)
		if _, err := io.WriteString(tlsConn, "not-an-http-request\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		_ = tlsConn.Close()
		assertMITMTransportEntry(t, proxy, "TLS interception received an invalid HTTP request")
	})

	t.Run("decrypted request body read", func(t *testing.T) {
		ca, err := LoadOrCreateCA(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, ca)
		server := httptest.NewServer(proxy)
		defer server.Close()

		tlsConn := openTrustedMITMTunnel(t, server.URL, ca)
		if _, err := io.WriteString(tlsConn, "POST /api/chat/completion HTTP/1.1\r\nHost: claude.ai\r\nContent-Length: 4\r\n\r\nx"); err != nil {
			t.Fatal(err)
		}
		if err := tlsConn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		assertMITMRequestErrorEntry(t, proxy, http.StatusBadRequest, "TLS interception could not read the decrypted request body")
	})

	t.Run("oversized decrypted request body", func(t *testing.T) {
		ca, err := LoadOrCreateCA(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		proxy := NewProxy(&Config{path: filepath.Join(t.TempDir(), "client-config.json")}, ca)
		server := httptest.NewServer(proxy)
		defer server.Close()

		tlsConn := openTrustedMITMTunnel(t, server.URL, ca)
		if _, err := io.WriteString(tlsConn, "POST /api/chat/completion HTTP/1.1\r\nHost: claude.ai\r\nContent-Length: 4194305\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if err := tlsConn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		assertMITMRequestErrorEntry(t, proxy, http.StatusRequestEntityTooLarge, "TLS interception rejected an oversized decrypted request body")
	})
}

func TestExpectedMITMRequestStreamEnd(t *testing.T) {
	for _, err := range []error{
		io.EOF,
		net.ErrClosed,
		io.ErrClosedPipe,
		&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
	} {
		if !expectedMITMRequestStreamEnd(err) {
			t.Fatalf("expected connection end was rejected: %v", err)
		}
	}
	if expectedMITMRequestStreamEnd(errors.New("malformed request line")) {
		t.Fatal("malformed request was accepted as a normal connection end")
	}
}

func mitmFailureTestClient(t *testing.T, proxyServer string, roots *x509.CertPool) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse(proxyServer)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		DisableKeepAlives: true,
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 3 * time.Second}
}

func openTrustedMITMTunnel(t *testing.T, proxyServer string, ca *WFCA) *tls.Conn {
	return openTrustedMITMTunnelForHost(t, proxyServer, ca, "claude.ai")
}

func openTrustedMITMTunnelForHost(t *testing.T, proxyServer string, ca *WFCA, host string) *tls.Conn {
	t.Helper()
	serverURL, err := url.Parse(proxyServer)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", serverURL.Host, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.WriteString(conn, "CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT status = %q, err=%v", status, err)
	}
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			t.Fatal(readErr)
		}
		if line == "\r\n" {
			break
		}
	}
	var tlsRaw net.Conn = conn
	if reader.Buffered() > 0 {
		tlsRaw = &peekedConn{Conn: conn, r: reader}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("failed to trust test WCF CA")
	}
	tlsConn := tls.Client(tlsRaw, &tls.Config{RootCAs: roots, ServerName: host, NextProtos: []string{"http/1.1"}})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tlsConn
}

func assertMITMTransportEntry(t *testing.T, proxy *Proxy, detection string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries := proxy.RecentRequests(10)
		if len(entries) > 0 {
			entry := entries[0]
			if entry.Host != "claude.ai" || entry.Provider != "Claude" || entry.Method != http.MethodConnect ||
				entry.Action != "error" || entry.StatusCode != http.StatusBadGateway || entry.Detection != detection || entry.RequestID == "" {
				t.Fatalf("MITM transport entry = %+v", entry)
			}
			if entry.Path != "" || entry.RequestBody != "" || entry.ResponseBody != "" ||
				entry.RequestHeaders != nil || entry.ResponseHeaders != nil {
				t.Fatalf("MITM transport entry leaked request detail: %+v", entry)
			}
			if snapshot := proxy.stats.Snapshot(); snapshot.Errors != 1 {
				t.Fatalf("MITM transport error counters = %+v", snapshot)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("MITM transport failure did not reach Recent Requests")
}

func assertMITMRequestErrorEntry(t *testing.T, proxy *Proxy, status int, detection string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		entries := proxy.RecentRequests(10)
		if len(entries) > 0 {
			entry := entries[0]
			if entry.Host != "claude.ai" || entry.Provider != "Claude" || entry.Method != http.MethodPost ||
				entry.Path != "" || entry.Action != "error" || entry.StatusCode != status ||
				entry.Detection != detection || entry.RequestID == "" {
				t.Fatalf("MITM request error entry = %+v", entry)
			}
			if entry.FullURL != "" || entry.RequestBody != "" || entry.ResponseBody != "" || entry.QueryParams != nil ||
				entry.RequestHeaders != nil || entry.ResponseHeaders != nil {
				t.Fatalf("MITM request error entry leaked request detail: %+v", entry)
			}
			if snapshot := proxy.stats.Snapshot(); snapshot.Errors != 1 {
				t.Fatalf("MITM request error counters = %+v", snapshot)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("MITM request failure did not reach Recent Requests")
}
