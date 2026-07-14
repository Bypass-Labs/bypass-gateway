package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestNormalizeRemoteGatewayURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr error
	}{
		{name: "https", raw: " https://gateway.example/ ", want: "https://gateway.example"},
		{name: "https port", raw: "https://gateway.example:8443", want: "https://gateway.example:8443"},
		{name: "localhost http", raw: "http://localhost:8081/", want: "http://localhost:8081"},
		{name: "ipv4 loopback http", raw: "http://127.0.0.1:8081", want: "http://127.0.0.1:8081"},
		{name: "ipv6 loopback http", raw: "http://[::1]:8081", want: "http://[::1]:8081"},
		{name: "remote http", raw: "http://gateway.example", wantErr: errInsecureRemoteGateway},
		{name: "credentials", raw: "https://user:pass@gateway.example", wantErr: errors.New("invalid")},
		{name: "path", raw: "https://gateway.example/base", wantErr: errors.New("invalid")},
		{name: "query", raw: "https://gateway.example?token=x", wantErr: errors.New("invalid")},
		{name: "relative", raw: "gateway.example", wantErr: errors.New("invalid")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeRemoteGatewayURL(tt.raw)
			if tt.wantErr != nil {
				if err == nil {
					t.Fatalf("normalize = %q, want error", got)
				}
				if errors.Is(tt.wantErr, errInsecureRemoteGateway) && !errors.Is(err, errInsecureRemoteGateway) {
					t.Fatalf("error = %v, want errInsecureRemoteGateway", err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("normalize = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestRemoteGatewayHTTPClientRefusesRedirect(t *testing.T) {
	var proxyCalls atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyCalls.Add(1)
		http.Error(w, "ambient proxy must not receive gateway traffic", http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var targetCalls atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		targetCalls.Add(1)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	client := remoteGatewayHTTPClient(time.Second)
	if client.Transport != directTransport {
		t.Fatal("gateway client must use the direct transport")
	}
	response, err := client.Get(source.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("status = %d, want 307", response.StatusCode)
	}
	if targetCalls.Load() != 0 {
		t.Fatalf("redirect target calls = %d, want 0", targetCalls.Load())
	}
	if proxyCalls.Load() != 0 {
		t.Fatalf("ambient proxy calls = %d, want 0", proxyCalls.Load())
	}
}

func TestRemoteGatewayHTTPClientBypassesAmbientProxy(t *testing.T) {
	var proxyCalls atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyCalls.Add(1)
		http.Error(w, "ambient proxy must not receive gateway traffic", http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	var gatewayCalls atomic.Int64
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gatewayCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer gateway.Close()

	client := remoteGatewayHTTPClient(time.Second)
	if client.Transport != directTransport {
		t.Fatal("gateway client must use the direct transport")
	}
	response, err := client.Get(gateway.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusNoContent)
	}
	if gatewayCalls.Load() != 1 {
		t.Fatalf("gateway calls = %d, want 1", gatewayCalls.Load())
	}
	if proxyCalls.Load() != 0 {
		t.Fatalf("ambient proxy calls = %d, want 0", proxyCalls.Load())
	}
}

func TestNormalizeRemoteDownloadBase(t *testing.T) {
	tests := []struct {
		raw  string
		want string
		err  bool
	}{
		{raw: "https://downloads.example/latest/", want: "https://downloads.example/latest"},
		{raw: "http://127.0.0.1:8080/releases", want: "http://127.0.0.1:8080/releases"},
		{raw: "http://downloads.example/latest", err: true},
		{raw: "https://user:pass@downloads.example/latest", err: true},
		{raw: "https://downloads.example/latest?token=secret", err: true},
		{raw: "file:///tmp/releases", err: true},
	}
	for _, tt := range tests {
		got, err := normalizeRemoteDownloadBase(tt.raw)
		if tt.err {
			if err == nil {
				t.Errorf("normalizeRemoteDownloadBase(%q) = %q, want error", tt.raw, got)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("normalizeRemoteDownloadBase(%q) = %q, %v; want %q", tt.raw, got, err, tt.want)
		}
	}
}
