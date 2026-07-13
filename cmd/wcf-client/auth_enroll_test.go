package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestEnrollSendsAndRetainsStableRandomDeviceID(t *testing.T) {
	var received []enrollRequest
	var correlations []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req enrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		received = append(received, req)
		correlations = append(correlations, r.Header.Get("X-Correlation-ID"))
		w.Header().Set("X-Correlation-ID", r.Header.Get("X-Correlation-ID"))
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
	if received[0].Device.Arch == "" || received[1].Device.Arch != received[0].Device.Arch {
		t.Fatalf("device architecture was not sent consistently: first=%q second=%q", received[0].Device.Arch, received[1].Device.Arch)
	}
	if len(correlations) != 2 || correlations[0] == correlations[1] {
		t.Fatalf("correlation IDs = %q, want one unique ID per attempt", correlations)
	}
	for _, correlationID := range correlations {
		if parsed, err := uuid.Parse(correlationID); err != nil || parsed == uuid.Nil {
			t.Fatalf("invalid enrollment correlation ID %q: %v", correlationID, err)
		}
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

func TestEnrollMapsStructuredGatewayFailuresToActionableErrors(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status        int
		body          string
		want          string
		dontExpose    string
		wantReference string
	}{
		{
			name:          "unknown app id",
			status:        http.StatusUnauthorized,
			body:          `{"ok":false,"code":"unknown_app_id","message":"invalid app_id","error":"invalid app_id","correlation_id":"de305d54-75b4-431b-adb2-eb6b9e546014"}`,
			want:          "verify the App ID and Tenant URL",
			wantReference: "de305d54-75b4-431b-adb2-eb6b9e546014",
		},
		{
			name:   "unsupported client",
			status: http.StatusBadRequest,
			body:   `{"ok":false,"code":"invalid_request","message":"bad json","error":"bad json"}`,
			want:   "install the latest client and retry",
		},
		{
			name:   "rate limit legacy response",
			status: http.StatusTooManyRequests,
			body:   `{"ok":false,"error":"too many enrollment attempts"}`,
			want:   "wait a few minutes before retrying",
		},
		{
			name:       "unsafe gateway message",
			status:     http.StatusBadRequest,
			body:       `{"code":"custom_error","message":"unsafe\u001b[31mmessage"}`,
			want:       "verify the Tenant URL and App ID",
			dontExpose: "unsafe",
		},
		{
			name:       "printable internal gateway message",
			status:     http.StatusBadRequest,
			body:       `{"code":"custom_error","message":"database password is internal-detail"}`,
			want:       "verify the Tenant URL and App ID",
			dontExpose: "internal-detail",
		},
		{
			name:       "non json response",
			status:     http.StatusBadRequest,
			body:       `<html>upstream failure</html>`,
			want:       "verify the Tenant URL and App ID",
			dontExpose: "upstream failure",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			cfg := &Config{TenantURL: server.URL, AppID: "app-secret", path: filepath.Join(t.TempDir(), "config.json")}
			err := Enroll(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Enroll() error = %v, want actionable text containing %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), http.StatusText(tc.status)) {
				t.Fatalf("Enroll() error = %q, want status context %q", err, http.StatusText(tc.status))
			}
			if tc.dontExpose != "" && strings.Contains(err.Error(), tc.dontExpose) {
				t.Fatalf("Enroll() exposed unsafe response text: %q", err)
			}
			if tc.wantReference != "" && !strings.Contains(err.Error(), "reference "+tc.wantReference) {
				t.Fatalf("Enroll() error = %q, want correlation reference %q", err, tc.wantReference)
			}
			if cfg.Snapshot().AuthToken != "" {
				t.Fatal("failed enrollment persisted an auth token")
			}
		})
	}
}

func TestEnrollSanitizesSuccessfulHTTPRejections(t *testing.T) {
	const correlationID = "de305d54-75b4-431b-adb2-eb6b9e546014"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Correlation-ID", correlationID)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false, "code": "custom_error", "error": "database password is internal-detail",
		})
	}))
	defer server.Close()

	cfg := &Config{TenantURL: server.URL, AppID: "app-secret", path: filepath.Join(t.TempDir(), "config.json")}
	err := Enroll(cfg)
	if err == nil || !strings.Contains(err.Error(), "verify the Tenant URL and App ID") ||
		!strings.Contains(err.Error(), "reference "+correlationID) {
		t.Fatalf("Enroll() error = %v, want safe advice and correlation reference", err)
	}
	if strings.Contains(err.Error(), "internal-detail") || strings.Contains(err.Error(), "database password") {
		t.Fatalf("Enroll() exposed gateway details: %q", err)
	}
}

func TestEnrollmentGatewayErrorDoesNotExposeRemoteReasonPhrase(t *testing.T) {
	resp := &http.Response{
		StatusCode: http.StatusBadRequest,
		Status:     "400 database password is internal-detail",
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(`{"code":"custom_error"}`)),
	}

	got := enrollmentGatewayError(resp).Error()
	if !strings.Contains(got, "400 Bad Request") {
		t.Fatalf("error = %q, want standard status text", got)
	}
	if strings.Contains(got, "internal-detail") || strings.Contains(got, "database password") {
		t.Fatalf("error exposed remote reason phrase: %q", got)
	}
}

func TestEnrollmentTransportErrorsAreActionableAndSanitized(t *testing.T) {
	const correlationID = "de305d54-75b4-431b-adb2-eb6b9e546014"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{name: "dns", err: &net.DNSError{Err: "no such host", Name: "missing.example"}, want: "host could not be found"},
		{name: "dns timeout", err: &net.DNSError{Err: "timeout", Name: "slow.example", IsTimeout: true}, want: "gateway timed out"},
		{name: "timeout", err: context.DeadlineExceeded, want: "gateway timed out"},
		{name: "certificate", err: x509.UnknownAuthorityError{}, want: "TLS certificate"},
		{name: "tls alert", err: tls.AlertError(40), want: "TLS handshake"},
		{name: "connection", err: errors.New("dial tcp 192.0.2.1: secret internal detail"), want: "could not connect to the gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := enrollmentTransportError(tc.err, correlationID).Error()
			if !strings.Contains(got, tc.want) || !strings.Contains(got, "reference "+correlationID) {
				t.Fatalf("error = %q, want actionable text %q and reference", got, tc.want)
			}
			if strings.Contains(got, "192.0.2.1") || strings.Contains(got, "secret internal detail") {
				t.Fatalf("transport error exposed internal detail: %q", got)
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
