// auth.go — client authentication and enrollment.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	neturl "net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

// enrollResponse is the gateway's response to POST /api/client/enroll.
type enrollResponse struct {
	OK                      bool   `json:"ok"`
	Code                    string `json:"code,omitempty"`
	Message                 string `json:"message,omitempty"`
	Error                   string `json:"error,omitempty"`
	ProjectID               string `json:"project_id,omitempty"`
	APIKey                  string `json:"api_key,omitempty"`
	AuthToken               string `json:"auth_token,omitempty"`
	RefreshToken            string `json:"refresh_token,omitempty"`
	Email                   string `json:"email,omitempty"`
	CorrelationID           string `json:"correlation_id,omitempty"`
	SchemaVersion           int    `json:"schema_version,omitempty"`
	GatewayVersion          string `json:"gateway_version,omitempty"`
	SupportedSchemaVersions []int  `json:"supported_schema_versions,omitempty"`
}

// tokenResponse is the gateway's response to POST /api/client/token.
type tokenResponse struct {
	AuthToken    string `json:"auth_token"`
	RefreshToken string `json:"refresh_token"`
	Email        string `json:"email"`
	Error        string `json:"error,omitempty"`
}

// enrollRequest is the payload sent to POST /api/client/enroll.
type enrollRequest struct {
	SchemaVersion  int        `json:"schema_version"`
	ClientVersion  string     `json:"client_version"`
	ClientBuild    string     `json:"client_build"`
	ExpectedTenant string     `json:"expected_tenant_id,omitempty"`
	AppID          string     `json:"app_id"`
	DeviceID       string     `json:"device_id"`
	Device         DeviceInfo `json:"device"`
}

const clientEnrollmentSchemaVersion = 1

// Enroll validates the org enrollment credential and receives a minimal
// device session. Human roles require the separate verified IdP exchange.
func Enroll(cfg *Config) error {
	snap := cfg.Snapshot()
	result, err := requestEnrollment(cfg, snap.TenantURL, snap.AppID)
	if err != nil {
		return err
	}

	// Store auth tokens from enrollment. Callers that need to replace the
	// target as part of enrollment use CompleteOrgEnrollment instead.
	cfg.SetAuth(result.AuthToken, result.RefreshToken, result.Email)
	cfg.SetTenantID(result.ProjectID)

	slog.Info("enrolled",
		"correlation_id", result.CorrelationID,
		"gateway_configured", snap.TenantURL != "",
		"identity_present", result.Email != "",
		"authenticated", result.AuthToken != "")
	return nil
}

// requestEnrollment validates an organization enrollment without changing the
// active gateway target or credentials. This lets the dashboard commit the new
// target atomically only after the remote gateway has accepted the device.
func requestEnrollment(cfg *Config, tenantURL, appID string) (enrollResponse, error) {
	correlationID := uuid.NewString()
	normalizedTenantURL, err := normalizeRemoteGatewayURL(tenantURL)
	if err != nil {
		return enrollResponse{}, newEnrollmentFailure("invalid_url", enrollmentURLAdvice(err), correlationID, 0, false)
	}
	if !validEnrollmentAppID(appID) {
		return enrollResponse{}, newEnrollmentFailure("invalid_app_id",
			"the App ID is invalid; enter the exact App ID supplied by your administrator", correlationID, 0, false)
	}

	hadDeviceIdentity := cfg.Snapshot().DeviceID != ""
	deviceID, err := cfg.EnsureDeviceID()
	if err != nil {
		return enrollResponse{}, newEnrollmentFailure("local_identity_failure",
			"could not create a stable device identity; check access to the WebCook configuration folder and retry", "", 0, true)
	}
	// Persist the identity before the first network attempt. A process exit or a
	// transient gateway failure can then be retried idempotently with the same
	// device rather than creating a second fleet record.
	if !hadDeviceIdentity {
		if err := cfg.Save(); err != nil {
			return enrollResponse{}, newEnrollmentFailure("local_storage_failure",
				"could not save the stable device identity; check access to the WebCook configuration folder and retry", "", 0, true)
		}
	}
	snapshot := cfg.Snapshot()
	expectedTenant := ""
	if snapshot.TenantID != "" && snapshot.AppID == appID {
		if activeURL, activeErr := normalizeRemoteGatewayURL(snapshot.TenantURL); activeErr == nil && activeURL == normalizedTenantURL {
			if !validEnrollmentTenantID(snapshot.TenantID) {
				return enrollResponse{}, newEnrollmentFailure("invalid_local_configuration",
					"the saved tenant identity is invalid; reconnect this organization or contact your administrator",
					correlationID, 0, false)
			}
			expectedTenant = snapshot.TenantID
		}
	}
	device := CollectDeviceInfo()
	slog.Info("client_enrollment_attempt",
		"correlation_id", correlationID,
		"gateway_configured", normalizedTenantURL != "",
		"schema_version", clientEnrollmentSchemaVersion,
		"client_version", version,
		"client_build", buildID,
		"expected_tenant_set", expectedTenant != "",
		"hostname_present", device.Hostname != "",
		"os", device.OS,
		"os_version", device.OSVersion,
		"entra_joined", device.EntraJoined)

	url, err := remoteGatewayEndpoint(normalizedTenantURL, "/api/client/enroll")
	if err != nil {
		return enrollResponse{}, newEnrollmentFailure("invalid_url", enrollmentURLAdvice(err), correlationID, 0, false)
	}
	body, _ := json.Marshal(enrollRequest{
		SchemaVersion:  clientEnrollmentSchemaVersion,
		ClientVersion:  version,
		ClientBuild:    buildID,
		ExpectedTenant: expectedTenant,
		AppID:          appID,
		DeviceID:       deviceID,
		Device:         device,
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return enrollResponse{}, fmt.Errorf("enroll request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Correlation-ID", correlationID)
	req.Header.Set("X-WCF-Enrollment-Schema", fmt.Sprint(clientEnrollmentSchemaVersion))

	client := remoteGatewayHTTPClient(15 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return enrollResponse{}, enrollmentTransportError(err, correlationID)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return enrollResponse{}, enrollmentGatewayError(resp)
	}
	var result enrollResponse
	if err := decodeGatewayAuthResponse(resp.Body, &result); err != nil {
		return enrollResponse{}, newEnrollmentFailure("invalid_gateway_response",
			"the gateway returned an invalid enrollment response; retry, then contact your administrator if it continues", correlationID, resp.StatusCode, true)
	}
	if result.CorrelationID = safeGatewayCorrelationID(result.CorrelationID); result.CorrelationID == "" {
		result.CorrelationID = safeGatewayCorrelationID(resp.Header.Get("X-Correlation-ID"))
	}
	if result.CorrelationID == "" {
		result.CorrelationID = correlationID
	}
	if !result.OK {
		advice := enrollmentErrorAdvice(
			safeGatewayErrorCode(result.Code),
			firstSafeGatewayErrorMessage(result.Message, result.Error),
		)
		if advice == "" {
			advice = "the gateway rejected enrollment; verify the Tenant URL and App ID"
		}
		return enrollResponse{}, newEnrollmentFailure(
			safeGatewayErrorCode(result.Code), advice, result.CorrelationID, resp.StatusCode,
			enrollmentErrorRetryable(result.Code, resp.StatusCode),
		)
	}
	if result.SchemaVersion != clientEnrollmentSchemaVersion {
		return enrollResponse{}, newEnrollmentFailure("incompatible_gateway",
			"the gateway does not support this client's enrollment protocol; update the gateway or contact your administrator",
			result.CorrelationID, resp.StatusCode, false)
	}
	result.GatewayVersion = strings.TrimSpace(result.GatewayVersion)
	if result.GatewayVersion == "" || len(result.GatewayVersion) > 128 || containsControl(result.GatewayVersion) {
		return enrollResponse{}, newEnrollmentFailure("invalid_gateway_response",
			"the gateway returned an invalid version handshake; retry, then contact your administrator if it continues",
			result.CorrelationID, resp.StatusCode, true)
	}
	if err := validateGatewayCredentials(result.AuthToken, result.RefreshToken, result.Email, true); err != nil {
		return enrollResponse{}, fmt.Errorf("enroll: %w", err)
	}
	if !validEnrollmentTenantID(result.ProjectID) {
		return enrollResponse{}, newEnrollmentFailure("invalid_gateway_response",
			"the gateway returned an invalid tenant identity; contact your administrator", result.CorrelationID, resp.StatusCode, false)
	}
	if err := validateEnrollmentTokenAudience(result.AuthToken, result.ProjectID); err != nil {
		return enrollResponse{}, newEnrollmentFailure("invalid_gateway_response",
			"the gateway returned credentials for a different tenant; contact your administrator",
			result.CorrelationID, resp.StatusCode, false)
	}
	if expectedTenant != "" && result.ProjectID != expectedTenant {
		return enrollResponse{}, newEnrollmentFailure("tenant_mismatch",
			"the gateway returned a different tenant for an existing enrollment; verify the Tenant URL and contact your administrator",
			result.CorrelationID, http.StatusConflict, false)
	}
	slog.Info("client_enrollment_accepted",
		"correlation_id", result.CorrelationID,
		"gateway_version", result.GatewayVersion,
		"schema_version", result.SchemaVersion,
		"tenant_identity_present", result.ProjectID != "")
	return result, nil
}

func validEnrollmentAppID(value string) bool {
	if len(value) < 3 || len(value) > 128 || !isASCIIAlphaNumeric(value[0]) {
		return false
	}
	for index := 1; index < len(value); index++ {
		char := value[index]
		if !isASCIIAlphaNumeric(char) && char != '.' && char != '_' && char != ':' && char != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNumeric(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
}

func validEnrollmentTenantID(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) || unicode.IsSpace(char) || strings.ContainsRune("/?#", char) {
			return false
		}
	}
	return true
}

// Enrollment accepts opaque access tokens for backwards compatibility. When a
// gateway returns a JWT, its unverified audience must still agree with the
// separately returned tenant identity before either value is persisted.
func validateEnrollmentTokenAudience(authToken, tenantID string) error {
	parts := strings.Split(authToken, ".")
	if len(parts) != 3 {
		return nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("invalid JWT payload")
	}
	var claims struct {
		Audience json.RawMessage `json:"aud"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || len(claims.Audience) == 0 {
		return errors.New("invalid JWT audience")
	}
	want := "aifw://" + tenantID
	var audience string
	if err := json.Unmarshal(claims.Audience, &audience); err == nil {
		if audience == want {
			return nil
		}
		return errors.New("JWT audience does not match tenant")
	}
	var audiences []string
	if err := json.Unmarshal(claims.Audience, &audiences); err != nil {
		return errors.New("invalid JWT audience")
	}
	for _, candidate := range audiences {
		if candidate == want {
			return nil
		}
	}
	return errors.New("JWT audience does not match tenant")
}

// LoginViaGateway opens the browser to the gateway's login page, which
// will redirect back to the client's callback endpoint with a Firebase token.
// Used for org mode (includes App ID in the URL). state is a single-use token
// embedded in the callback URL so handleAuthCallback can reject CSRF/replay.
func LoginViaGateway(cfg *Config, state string) error {
	snap := cfg.Snapshot()
	baseURL, err := normalizeRemoteGatewayURL(snap.TenantURL)
	if err != nil {
		return fmt.Errorf("login gateway: %w", err)
	}
	callbackURL := fmt.Sprintf("http://%s/auth/callback?state=%s", snap.DashboardAddr, neturl.QueryEscape(state))
	q := neturl.Values{}
	q.Set("callback", callbackURL)
	q.Set("app_id", snap.AppID)
	loginURL := baseURL + "/login?" + q.Encode()

	slog.Info("opening_browser", "gateway", baseURL)
	return openBrowser(loginURL)
}

// LoginSelfServe opens the browser to the gateway's login page for
// self-serve Firebase authentication. No App ID is required — the user
// authenticates directly and the Firebase token is stored locally. state is a
// single-use token embedded in the callback URL (see LoginViaGateway).
func LoginSelfServe(cfg *Config, state string) error {
	snap := cfg.Snapshot()
	callbackURL := fmt.Sprintf("http://%s/auth/callback?state=%s", snap.DashboardAddr, neturl.QueryEscape(state))
	gatewayURL := snap.GatewayURL
	if snap.Mode == "org" && snap.TenantURL != "" {
		gatewayURL = snap.TenantURL
	}
	gateway, err := normalizeRemoteGatewayURL(gatewayURL)
	if err != nil {
		return fmt.Errorf("login gateway: %w", err)
	}
	q := neturl.Values{}
	q.Set("callback", callbackURL)
	loginURL := gateway + "/login?" + q.Encode()

	slog.Info("opening_browser_selfserve", "gateway", gateway)
	return openBrowser(loginURL)
}

// ExchangeToken sends a Firebase ID token to the gateway and gets back
// a WCF auth token for ongoing API use.
func ExchangeToken(cfg *Config, firebaseToken string) error {
	deviceID, err := cfg.EnsureDeviceID()
	if err != nil {
		return fmt.Errorf("token exchange device identity: %w", err)
	}
	snap := cfg.Snapshot()
	url, err := remoteGatewayEndpoint(snap.TenantURL, "/api/client/token")
	if err != nil {
		return fmt.Errorf("token exchange: %w", err)
	}
	body, _ := json.Marshal(map[string]string{
		"app_id":         snap.AppID,
		"firebase_token": firebaseToken,
		"device_id":      deviceID,
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("token exchange: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := remoteGatewayHTTPClient(15 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("token exchange: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("token exchange: gateway returned %s", resp.Status)
	}
	var result tokenResponse
	if err := decodeGatewayAuthResponse(resp.Body, &result); err != nil {
		return fmt.Errorf("token exchange: bad response: %w", err)
	}
	if result.Error != "" {
		return fmt.Errorf("token exchange: %s", result.Error)
	}
	if err := validateGatewayCredentials(result.AuthToken, result.RefreshToken, result.Email, true); err != nil {
		return fmt.Errorf("token exchange: %w", err)
	}

	cfg.SetAuth(result.AuthToken, result.RefreshToken, result.Email)
	return cfg.Save()
}

// RefreshAuth refreshes the auth token using the refresh token.
func RefreshAuth(cfg *Config) error {
	unlock := cfg.lockAuthRefresh()
	defer unlock()

	snap := cfg.Snapshot()
	if snap.RefreshToken == "" {
		return fmt.Errorf("no refresh token")
	}
	url, err := remoteGatewayEndpoint(snap.TenantURL, "/api/client/refresh")
	if err != nil {
		return fmt.Errorf("refresh: %w", err)
	}
	body, _ := json.Marshal(map[string]string{
		"app_id":        snap.AppID,
		"refresh_token": snap.RefreshToken,
		"device_id":     snap.DeviceID,
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	client := remoteGatewayHTTPClient(15 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("refresh: gateway returned %s", resp.Status)
	}
	var result tokenResponse
	if err := decodeGatewayAuthResponse(resp.Body, &result); err != nil {
		return err
	}
	if result.Error != "" {
		return fmt.Errorf("refresh: %s", result.Error)
	}
	if err := validateGatewayCredentials(result.AuthToken, result.RefreshToken, result.Email, false); err != nil {
		return fmt.Errorf("refresh: %w", err)
	}
	newRefresh := result.RefreshToken
	if newRefresh == "" {
		newRefresh = snap.RefreshToken
	}
	cfg.SetAuth(result.AuthToken, newRefresh, snap.Email)
	return cfg.Save()
}

const maxGatewayAuthResponseBytes = 64 << 10

type gatewayErrorResponse struct {
	OK                      bool   `json:"ok,omitempty"`
	Code                    string `json:"code,omitempty"`
	Message                 string `json:"message,omitempty"`
	Error                   string `json:"error,omitempty"`
	CorrelationID           string `json:"correlation_id,omitempty"`
	SchemaVersion           int    `json:"schema_version,omitempty"`
	GatewayVersion          string `json:"gateway_version,omitempty"`
	SupportedSchemaVersions []int  `json:"supported_schema_versions,omitempty"`
}

// enrollmentFailure is safe to return through the local dashboard API. It
// retains machine-readable recovery semantics without exposing gateway response
// bodies, credentials, network addresses, or internal server errors.
type enrollmentFailure struct {
	Code          string
	Advice        string
	CorrelationID string
	HTTPStatus    int
	Retryable     bool
}

func newEnrollmentFailure(code, advice, correlationID string, status int, retryable bool) *enrollmentFailure {
	code = safeGatewayErrorCode(code)
	if code == "" {
		code = "enrollment_failed"
	}
	return &enrollmentFailure{
		Code:          code,
		Advice:        advice,
		CorrelationID: safeGatewayCorrelationID(correlationID),
		HTTPStatus:    status,
		Retryable:     retryable,
	}
}

func (e *enrollmentFailure) Error() string {
	if e == nil {
		return "enroll: enrollment failed"
	}
	status := ""
	if e.HTTPStatus > 0 {
		statusText := http.StatusText(e.HTTPStatus)
		if statusText == "" {
			statusText = "HTTP error"
		}
		status = fmt.Sprintf(" (gateway returned %d %s)", e.HTTPStatus, statusText)
	}
	return "enroll: " + e.Advice + status + enrollmentReference(e.CorrelationID)
}

func enrollmentGatewayError(resp *http.Response) error {
	advice := enrollmentStatusAdvice(resp.StatusCode)
	correlationID := safeGatewayCorrelationID(resp.Header.Get("X-Correlation-ID"))
	code := "gateway_rejected"

	var result gatewayErrorResponse
	if err := decodeGatewayAuthResponse(resp.Body, &result); err == nil {
		if bodyCorrelationID := safeGatewayCorrelationID(result.CorrelationID); bodyCorrelationID != "" {
			correlationID = bodyCorrelationID
		}
		if structuredCode := safeGatewayErrorCode(result.Code); structuredCode != "" {
			code = structuredCode
		}
		message := safeGatewayErrorMessage(result.Message)
		if message == "" {
			message = safeGatewayErrorMessage(result.Error)
		}
		if structuredAdvice := enrollmentErrorAdvice(code, message); structuredAdvice != "" {
			advice = structuredAdvice
		}
	}

	failure := newEnrollmentFailure(code, advice, correlationID, resp.StatusCode,
		enrollmentErrorRetryable(code, resp.StatusCode))
	slog.Warn("client_enrollment_rejected",
		"code", failure.Code,
		"correlation_id", failure.CorrelationID,
		"gateway_status", resp.StatusCode,
		"retryable", failure.Retryable)
	return failure
}

func safeGatewayCorrelationID(value string) string {
	parsed, err := uuid.Parse(strings.TrimSpace(value))
	if err != nil || parsed == uuid.Nil {
		return ""
	}
	return parsed.String()
}

func enrollmentReference(correlationID string) string {
	if correlationID == "" {
		return ""
	}
	return " (reference " + correlationID + ")"
}

func enrollmentTransportError(err error, correlationID string) error {
	advice := "could not connect to the gateway; verify the Tenant URL, network connection, and proxy settings"
	code := "network_failure"

	var certificateVerification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var certificateInvalid x509.CertificateInvalidError
	var recordHeader tls.RecordHeaderError
	var tlsAlert tls.AlertError
	var dnsError *net.DNSError
	var networkError net.Error
	switch {
	case errors.As(err, &certificateVerification), errors.As(err, &unknownAuthority),
		errors.As(err, &hostname), errors.As(err, &certificateInvalid):
		advice = "could not verify the gateway TLS certificate; check the Tenant URL and system clock, then contact your administrator"
		code = "tls_failure"
	case errors.As(err, &recordHeader), errors.As(err, &tlsAlert):
		advice = "the gateway did not complete a valid TLS handshake; verify that the Tenant URL uses the correct https address"
		code = "tls_failure"
	case errors.Is(err, context.DeadlineExceeded):
		advice = "the gateway timed out; check the network connection and proxy settings, then retry"
		code = "network_timeout"
	case errors.As(err, &networkError) && networkError.Timeout():
		advice = "the gateway timed out; check the network connection and proxy settings, then retry"
		code = "network_timeout"
	case errors.As(err, &dnsError):
		advice = "the gateway host could not be found; check the Tenant URL and DNS connection"
		code = "network_failure"
	}
	slog.Warn("enrollment_transport_failed", "correlation_id", correlationID, "code", code)
	return newEnrollmentFailure(code, advice, correlationID, 0, true)
}

func enrollmentURLAdvice(err error) string {
	switch {
	case errors.Is(err, errInsecureRemoteGateway):
		return "the Tenant URL must use HTTPS unless it is a loopback test gateway"
	default:
		return "the Tenant URL is invalid; enter an HTTPS origin such as https://gateway.example.com without a path, query, or fragment"
	}
}

func enrollmentErrorRetryable(code string, status int) bool {
	switch safeGatewayErrorCode(code) {
	case "unknown_app_id", "invalid_app_id", "invalid_device_id", "unsupported_client_version",
		"expired_invitation", "tenant_mismatch", "device_revoked", "incompatible_gateway", "invalid_url":
		return false
	case "rate_limited", "enrollment_unavailable", "enrollment_service_unavailable",
		"registration_failed", "token_issue_failed", "server_failure", "network_failure", "network_timeout", "tls_failure":
		return true
	}
	return status == http.StatusTooManyRequests || status >= http.StatusInternalServerError
}

func safeGatewayErrorCode(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || len(value) > 64 {
		return ""
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' && char != '-' {
			return ""
		}
	}
	return strings.ReplaceAll(value, "-", "_")
}

func safeGatewayErrorMessage(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len([]rune(value)) > 512 || containsControl(value) {
		return ""
	}
	return value
}

func firstSafeGatewayErrorMessage(values ...string) string {
	for _, value := range values {
		if safe := safeGatewayErrorMessage(value); safe != "" {
			return safe
		}
	}
	return ""
}

func enrollmentErrorAdvice(code, message string) string {
	legacyCode := strings.NewReplacer(" ", "_", "-", "_", ".", "").Replace(strings.ToLower(message))
	for _, candidate := range []string{code, legacyCode} {
		switch candidate {
		case "invalid_app_id", "unknown_app_id", "a_valid_app_id_is_required":
			return "the App ID was not accepted; verify the App ID and Tenant URL"
		case "invalid_device_id", "a_valid_device_id_is_required":
			return "the local device identity is invalid; restart the client and retry"
		case "invalid_request", "bad_json", "invalid_json", "unsupported_client_version":
			return "the gateway rejected this client version; install the latest client and retry"
		case "expired_invitation", "invitation_expired":
			return "the enrollment invitation has expired; request a new invitation"
		case "tenant_mismatch":
			return "the App ID belongs to a different tenant; verify the Tenant URL"
		case "rate_limited", "too_many_enrollment_attempts":
			return "too many enrollment attempts; wait a few minutes before retrying"
		case "device_revoked", "device_enrollment_has_been_revoked":
			return "this device's enrollment was revoked; contact your organization administrator"
		case "enrollment_unavailable", "enrollment_service_unavailable":
			return "the enrollment service is temporarily unavailable; retry in a few minutes"
		case "registration_failed", "token_issue_failed", "failed_to_register_device", "failed_to_sign_token", "failed_to_issue_refresh_token":
			return "the gateway could not complete enrollment; retry, then contact your administrator if it continues"
		}
	}
	return ""
}

func enrollmentStatusAdvice(statusCode int) string {
	switch statusCode {
	case http.StatusBadRequest:
		return "the gateway rejected the enrollment request; verify the Tenant URL and App ID, then update the client if they are correct"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "the enrollment credentials were not accepted; verify the App ID with your organization administrator"
	case http.StatusConflict:
		return "the enrollment state changed; refresh your organization details and retry"
	case http.StatusTooManyRequests:
		return "too many enrollment attempts; wait a few minutes before retrying"
	default:
		if statusCode >= http.StatusInternalServerError {
			return "the enrollment service is temporarily unavailable; retry in a few minutes"
		}
		return "the gateway rejected enrollment; verify the Tenant URL and App ID"
	}
}

func decodeGatewayAuthResponse(body io.Reader, dst any) error {
	data, err := io.ReadAll(io.LimitReader(body, maxGatewayAuthResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxGatewayAuthResponseBytes {
		return fmt.Errorf("gateway response exceeds %d bytes", maxGatewayAuthResponseBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("gateway response contains trailing data")
	}
	return nil
}

func validateGatewayCredentials(authToken, refreshToken, email string, requireRefresh bool) error {
	if authToken == "" {
		return fmt.Errorf("gateway returned no auth token")
	}
	if len(authToken) > 32<<10 {
		return fmt.Errorf("gateway returned an oversized auth token")
	}
	if requireRefresh && refreshToken == "" {
		return fmt.Errorf("gateway returned no refresh token")
	}
	if len(refreshToken) > 4096 {
		return fmt.Errorf("gateway returned an oversized refresh token")
	}
	if len(email) > 320 || containsControl(email) {
		return fmt.Errorf("gateway returned an invalid identity")
	}
	return nil
}

// Tests replace the launcher so login handlers never open a real desktop browser.
var openBrowser = func(url string) error {
	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
		hideConsole(cmd)
		return cmd.Start()
	case "darwin":
		return exec.Command("/usr/bin/open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
