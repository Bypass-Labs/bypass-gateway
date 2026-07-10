package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnrollSendsAndRetainsStableRandomDeviceID(t *testing.T) {
	var received []enrollRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req enrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		received = append(received, req)
		_ = json.NewEncoder(w).Encode(enrollResponse{
			OK: true, ProjectID: "tenant-a", AuthToken: "access", RefreshToken: "refresh", Email: "device:test",
		})
	}))
	defer server.Close()

	cfg := &Config{TenantURL: server.URL, AppID: "app-secret", path: filepath.Join(t.TempDir(), "config.json")}
	if err := Enroll(cfg); err != nil {
		t.Fatal(err)
	}
	if err := Enroll(cfg); err != nil {
		t.Fatal(err)
	}
	if len(received) != 2 {
		t.Fatalf("requests = %d, want 2", len(received))
	}
	deviceID := received[0].DeviceID
	if !strings.HasPrefix(deviceID, "wcf_") || len(deviceID) < 32 {
		t.Fatalf("device_id = %q, want random wcf_ identifier", deviceID)
	}
	if received[1].DeviceID != deviceID || cfg.Snapshot().DeviceID != deviceID {
		t.Fatalf("device ID was not stable: first=%q second=%q config=%q", deviceID, received[1].DeviceID, cfg.Snapshot().DeviceID)
	}
}

func TestExchangeTokenSendsBoundDeviceID(t *testing.T) {
	var received map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(tokenResponse{
			AuthToken: "access", RefreshToken: "refresh", Email: "user@example.com",
		})
	}))
	defer server.Close()

	cfg := &Config{
		TenantURL: server.URL, AppID: "app-secret", DeviceID: "device-123",
		path: filepath.Join(t.TempDir(), "config.json"),
	}
	if err := ExchangeToken(cfg, "idp-token"); err != nil {
		t.Fatal(err)
	}
	if received["app_id"] != "app-secret" || received["firebase_token"] != "idp-token" || received["device_id"] != "device-123" {
		t.Fatalf("unexpected token exchange payload: %#v", received)
	}
}

func TestEnrollRejectsHTTPFailureAndMissingCredentials(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "http error with ok body", status: http.StatusInternalServerError, body: `{"ok":true,"auth_token":"access","refresh_token":"refresh"}`},
		{name: "missing refresh token", status: http.StatusOK, body: `{"ok":true,"auth_token":"access"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			cfg := &Config{TenantURL: server.URL, AppID: "app-secret", path: filepath.Join(t.TempDir(), "config.json")}
			if err := Enroll(cfg); err == nil {
				t.Fatal("invalid enrollment response was accepted")
			}
			if cfg.Snapshot().AuthToken != "" {
				t.Fatal("failed enrollment persisted an auth token")
			}
		})
	}
}

func TestDecodeGatewayAuthResponseIsBoundedAndStrict(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "unknown field", body: `{"auth_token":"access","refresh_token":"refresh","unexpected":true}`},
		{name: "trailing object", body: `{"auth_token":"access","refresh_token":"refresh"}{}`},
		{name: "oversized", body: `{"auth_token":"` + strings.Repeat("x", maxGatewayAuthResponseBytes) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var response tokenResponse
			if err := decodeGatewayAuthResponse(strings.NewReader(tc.body), &response); err == nil {
				t.Fatal("invalid gateway response was accepted")
			}
		})
	}
	var valid tokenResponse
	if err := decodeGatewayAuthResponse(strings.NewReader(`{"auth_token":"access","refresh_token":"refresh","email":"user@example.com"}`), &valid); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}
}
