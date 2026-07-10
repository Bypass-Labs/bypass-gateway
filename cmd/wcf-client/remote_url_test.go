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

	response, err := remoteGatewayHTTPClient(time.Second).Get(source.URL)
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
