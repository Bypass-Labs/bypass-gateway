package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
			SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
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
	if cfg.GetTenantID() != "tenant-a" {
		t.Fatalf("tenant identity = %q, want tenant-a", cfg.GetTenantID())
	}
	if received[0].Device.Arch == "" || received[1].Device.Arch != received[0].Device.Arch {
		t.Fatalf("device architecture was not sent consistently: first=%q second=%q", received[0].Device.Arch, received[1].Device.Arch)
	}
	for i, request := range received {
		if request.SchemaVersion != clientEnrollmentSchemaVersion || request.ClientVersion != version || request.ClientBuild != buildID {
			t.Fatalf("enrollment handshake = schema:%d version:%q build:%q", request.SchemaVersion, request.ClientVersion, request.ClientBuild)
		}
		wantTenant := ""
		if i == 1 {
			wantTenant = "tenant-a"
		}
		if request.ExpectedTenant != wantTenant {
			t.Fatalf("request %d expected tenant = %q, want %q", i, request.ExpectedTenant, wantTenant)
		}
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

func TestEnrollmentLogsDoNotExposeGatewayTenantOrIdentity(t *testing.T) {
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(enrollResponse{
			OK: true, ProjectID: "tenant-log-secret", AuthToken: "opaque-access", RefreshToken: "opaque-refresh",
			Email: "identity-log-secret@example.test", SchemaVersion: clientEnrollmentSchemaVersion,
			GatewayVersion: "test-gateway",
		})
	}))
	defer server.Close()
	cfg := &Config{TenantURL: server.URL, AppID: "app-secret", path: filepath.Join(t.TempDir(), "config.json")}
	if err := Enroll(cfg); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{server.URL, "tenant-log-secret", "identity-log-secret@example.test"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("client enrollment log exposed %q: %s", secret, logs.String())
		}
	}
	for _, marker := range []string{"gateway_configured=true", "tenant_identity_present=true", "identity_present=true"} {
		if !strings.Contains(logs.String(), marker) {
			t.Fatalf("privacy-preserving enrollment log is missing %q: %s", marker, logs.String())
		}
	}
}

func TestEnrollmentTenantBindingAllowsExplicitOrganizationSwitch(t *testing.T) {
	var received enrollRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
			return
		}
		_ = json.NewEncoder(w).Encode(enrollResponse{
			OK: true, ProjectID: "tenant-new", AuthToken: "access", RefreshToken: "refresh", Email: "device:test",
			SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
		})
	}))
	defer server.Close()

	cfg := &Config{
		Mode: "org", TenantURL: server.URL, TenantID: "tenant-old", AppID: "app-old", DeviceID: "device-123",
		AuthToken: "old-access", RefreshToken: "old-refresh", path: filepath.Join(t.TempDir(), "config.json"),
	}
	if _, err := requestEnrollment(cfg, server.URL, "app-new"); err != nil {
		t.Fatal(err)
	}
	if received.ExpectedTenant != "" {
		t.Fatalf("explicit organization switch was pinned to tenant %q", received.ExpectedTenant)
	}
}

func TestEnrollmentTenantBindingRejectsChangedSameTarget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(enrollResponse{
			OK: true, ProjectID: "tenant-other", AuthToken: "access", RefreshToken: "refresh", Email: "device:test",
			SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
		})
	}))
	defer server.Close()

	cfg := &Config{
		Mode: "org", TenantURL: server.URL, TenantID: "tenant-current", AppID: "app-current", DeviceID: "device-123",
		path: filepath.Join(t.TempDir(), "config.json"),
	}
	_, err := requestEnrollment(cfg, server.URL, "app-current")
	var failure *enrollmentFailure
	if !errors.As(err, &failure) || failure.Code != "tenant_mismatch" || failure.Retryable {
		t.Fatalf("same-target mismatch error = %#v, want non-retryable tenant_mismatch", err)
	}
}

func TestEnrollmentRejectsInvalidAppIDBeforeLocalOrNetworkSideEffects(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "config.json")
	cfg := &Config{path: path}
	_, err := requestEnrollment(cfg, server.URL, "invalid app")
	var failure *enrollmentFailure
	if !errors.As(err, &failure) || failure.Code != "invalid_app_id" || failure.Retryable {
		t.Fatalf("invalid App ID error = %#v, want non-retryable invalid_app_id", err)
	}
	if requests != 0 || cfg.Snapshot().DeviceID != "" {
		t.Fatalf("invalid App ID caused side effects: requests=%d device=%q", requests, cfg.Snapshot().DeviceID)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("invalid App ID created a config file: %v", statErr)
	}
}

func TestEnrollmentRejectsMalformedReturnedTenantIdentity(t *testing.T) {
	for _, tenantID := range []string{"", " tenant-a", "tenant a", "tenant\u00a0a", "tenant/a", "tenant?query", "tenant#fragment"} {
		t.Run(base64.RawURLEncoding.EncodeToString([]byte(tenantID)), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(enrollResponse{
					OK: true, ProjectID: tenantID, AuthToken: "access", RefreshToken: "refresh",
					SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
				})
			}))
			defer server.Close()
			cfg := &Config{path: filepath.Join(t.TempDir(), "config.json")}
			_, err := requestEnrollment(cfg, server.URL, "app-secret")
			var failure *enrollmentFailure
			if !errors.As(err, &failure) || failure.Code != "invalid_gateway_response" || failure.Retryable {
				t.Fatalf("tenant %q error = %#v, want non-retryable invalid_gateway_response", tenantID, err)
			}
			if cfg.Snapshot().TenantID != "" || cfg.Snapshot().AuthToken != "" {
				t.Fatalf("malformed tenant response was persisted: %+v", cfg.Snapshot())
			}
		})
	}
}

func TestEnrollmentJWTTokenAudienceContract(t *testing.T) {
	jwt := func(audience any) string {
		t.Helper()
		claims := map[string]any{}
		if audience != nil {
			claims["aud"] = audience
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".signature"
	}
	for _, tc := range []struct {
		name, token string
		wantError   bool
	}{
		{name: "legacy opaque", token: "opaque-access-token"},
		{name: "matching string audience", token: jwt("aifw://tenant-a")},
		{name: "matching audience list", token: jwt([]string{"other", "aifw://tenant-a"})},
		{name: "wrong audience", token: jwt("aifw://tenant-b"), wantError: true},
		{name: "missing audience", token: jwt(nil), wantError: true},
		{name: "malformed payload", token: "e30.not-base64.signature", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateEnrollmentTokenAudience(tc.token, "tenant-a")
			if (err != nil) != tc.wantError {
				t.Fatalf("validateEnrollmentTokenAudience() error = %v, wantError=%v", err, tc.wantError)
			}
		})
	}
}

func TestEnrollmentDoesNotPersistMismatchedJWTAudience(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"aifw://tenant-other"}`))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(enrollResponse{
			OK: true, ProjectID: "tenant-a", AuthToken: "e30." + payload + ".signature", RefreshToken: "refresh",
			SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
		})
	}))
	defer server.Close()

	cfg := &Config{TenantURL: server.URL, AppID: "app-secret", path: filepath.Join(t.TempDir(), "config.json")}
	err := Enroll(cfg)
	var failure *enrollmentFailure
	if !errors.As(err, &failure) || failure.Code != "invalid_gateway_response" {
		t.Fatalf("mismatched JWT error = %#v, want invalid_gateway_response", err)
	}
	if snapshot := cfg.Snapshot(); snapshot.TenantID != "" || snapshot.AuthToken != "" || snapshot.RefreshToken != "" {
		t.Fatalf("mismatched JWT credentials were persisted: %+v", snapshot)
	}
}

func TestEnrollmentRetryReusesPersistedDeviceIdentity(t *testing.T) {
	attempts := 0
	var deviceIDs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		var request enrollRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		deviceIDs = append(deviceIDs, request.DeviceID)
		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "code": "enrollment_unavailable"})
			return
		}
		_ = json.NewEncoder(w).Encode(enrollResponse{
			OK: true, ProjectID: "tenant-a", AuthToken: "access", RefreshToken: "refresh",
			SchemaVersion: clientEnrollmentSchemaVersion, GatewayVersion: "test-gateway",
		})
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "config.json")
	first := &Config{path: path}
	if _, err := requestEnrollment(first, server.URL, "app-secret"); err == nil {
		t.Fatal("transient failure was accepted")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second := &Config{path: path}
	if err := json.Unmarshal(data, second); err != nil {
		t.Fatal(err)
	}
	second.path = path
	if _, err := requestEnrollment(second, server.URL, "app-secret"); err != nil {
		t.Fatal(err)
	}
	if len(deviceIDs) != 2 || deviceIDs[0] == "" || deviceIDs[0] != deviceIDs[1] {
		t.Fatalf("retry device IDs = %q, want one stable persisted identity", deviceIDs)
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
		{name: "missing refresh token", status: http.StatusOK, body: `{"ok":true,"schema_version":1,"gateway_version":"test-gateway","auth_token":"access"}`},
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
