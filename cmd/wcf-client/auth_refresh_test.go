package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func testAuthConfig(t *testing.T, tenantURL string) *Config {
	t.Helper()
	return &Config{
		Mode:         "org",
		TenantURL:    tenantURL,
		TenantID:     testDesktopTenantID,
		AppID:        "app-1",
		DeviceID:     "device-123",
		AuthToken:    "old-token",
		RefreshToken: "refresh-1",
		Email:        "user@example.com",
		path:         filepath.Join(t.TempDir(), "client-config.json"),
	}
}

func TestRefreshAuthContextRotatesTokens(t *testing.T) {
	var refreshCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/client/refresh" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		refreshCalls.Add(1)
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req["app_id"] != "app-1" || req["refresh_token"] != "refresh-1" || req["device_id"] != "device-123" {
			t.Fatalf("unexpected refresh payload: %#v", req)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"auth_token":"new-token","refresh_token":"refresh-2"}`))
	}))
	defer srv.Close()

	cfg := testAuthConfig(t, srv.URL)
	if err := RefreshAuthContext(context.Background(), cfg); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", refreshCalls.Load())
	}
	if got := cfg.GetAuthToken(); got != "new-token" {
		t.Fatalf("auth token = %q, want new-token", got)
	}
	if got := cfg.GetRefreshToken(); got != "refresh-2" {
		t.Fatalf("refresh token = %q, want refresh-2", got)
	}
}

func TestClientRequestWithRefreshRetriesUnauthorized(t *testing.T) {
	var protectedCalls atomic.Int64
	var refreshCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/refresh":
			refreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"auth_token":"new-token"}`))
		case "/protected":
			protectedCalls.Add(1)
			if r.Header.Get("Authorization") == "Bearer old-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Header.Get("Authorization") != "Bearer new-token" {
				t.Fatalf("unexpected authorization header %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`ok`))
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	cfg := testAuthConfig(t, srv.URL)
	resp, err := doClientRequestWithRefresh(context.Background(), cfg, http.MethodGet, srv.URL+"/protected", nil, "")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if protectedCalls.Load() != 2 {
		t.Fatalf("protected calls = %d, want 2", protectedCalls.Load())
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", refreshCalls.Load())
	}
	if got := cfg.GetAuthToken(); got != "new-token" {
		t.Fatalf("auth token = %q, want new-token", got)
	}
}

func TestRejectedRefreshPersistsRecoveryWithoutLosingIdentity(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	cfg := testAuthConfig(t, srv.URL)
	if err := RefreshAuthContext(t.Context(), cfg); err == nil {
		t.Fatal("rejected refresh succeeded")
	}
	if cfg.Authenticated() || !cfg.Snapshot().AuthRejected {
		t.Fatal("rejected credentials reported authenticated")
	}
	if err := RefreshAuthContext(t.Context(), cfg); err == nil {
		t.Fatal("rejected session retried without sign-in")
	}
	if calls.Load() != 1 {
		t.Fatalf("refresh storm: %d calls", calls.Load())
	}
	data, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatal(err)
	}
	var restored Config
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.Authenticated() || restored.DeviceID != "device-123" || restored.RefreshToken != "refresh-1" || !restored.Enrolled() {
		t.Fatal("restart lost the recovery state or enrollment identity")
	}
	restored.SetAuth("new-sign-in", "new-refresh", "user@example.com")
	if !restored.Authenticated() || restored.Snapshot().AuthRejected {
		t.Fatal("sign-in did not recover authentication")
	}
}

func TestRefreshFailureDoesNotInvalidateSessionOnNetworkOrServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer srv.Close()
	cfg := testAuthConfig(t, srv.URL)
	if err := RefreshAuthContext(t.Context(), cfg); err == nil {
		t.Fatal("expected server failure")
	}
	if !cfg.Authenticated() {
		t.Fatal("transient outage incorrectly requires sign-in")
	}
}

func TestLateUnauthorizedResponseDoesNotRotateNewSession(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(http.StatusUnauthorized) }))
	defer srv.Close()
	cfg := testAuthConfig(t, srv.URL)
	cfg.SetAuth("already-rotated", "new-refresh", "user@example.com")
	if err := refreshAuthContext(t.Context(), cfg, "old-token"); err != nil {
		t.Fatal(err)
	}
	cfg.rejectAuth("old-token")
	if calls.Load() != 0 || !cfg.Authenticated() {
		t.Fatal("late response invalidated the newer session")
	}
}

func TestRefreshCannotOverwriteAChangedOrganization(t *testing.T) {
	cfg := testAuthConfig(t, "https://original.example")
	before := cfg.Snapshot()
	cfg.CompleteOrgEnrollment("https://new.example", "new-tenant", "new-app", "new-access", "new-refresh", "new@example.com")
	if err := cfg.commitAuthRefresh(before, "stale-access", "stale-refresh"); err == nil {
		t.Fatal("stale refresh overwrote newer enrollment")
	}
	if cfg.GetAuthToken() != "new-access" || cfg.Snapshot().TenantID != "new-tenant" {
		t.Fatal("new session corrupted")
	}
}
