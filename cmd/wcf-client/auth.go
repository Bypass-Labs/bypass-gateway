// auth.go — client authentication and enrollment.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	neturl "net/url"
	"os/exec"
	"runtime"
	"time"
)

// enrollResponse is the gateway's response to POST /api/client/enroll.
type enrollResponse struct {
	OK           bool   `json:"ok"`
	Error        string `json:"error,omitempty"`
	ProjectID    string `json:"project_id,omitempty"`
	APIKey       string `json:"api_key,omitempty"`
	AuthToken    string `json:"auth_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Email        string `json:"email,omitempty"`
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
	AppID    string     `json:"app_id"`
	DeviceID string     `json:"device_id"`
	Device   DeviceInfo `json:"device"`
}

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

	slog.Info("enrolled",
		"tenant", snap.TenantURL,
		"email", result.Email,
		"authenticated", result.AuthToken != "")
	return nil
}

// requestEnrollment validates an organization enrollment without changing the
// active gateway target or credentials. This lets the dashboard commit the new
// target atomically only after the remote gateway has accepted the device.
func requestEnrollment(cfg *Config, tenantURL, appID string) (enrollResponse, error) {
	deviceID, err := cfg.EnsureDeviceID()
	if err != nil {
		return enrollResponse{}, err
	}
	device := CollectDeviceInfo()
	slog.Info("device_info",
		"hostname", device.Hostname,
		"os", device.OS,
		"os_version", device.OSVersion,
		"entra_joined", device.EntraJoined)

	url, err := remoteGatewayEndpoint(tenantURL, "/api/client/enroll")
	if err != nil {
		return enrollResponse{}, fmt.Errorf("enroll: %w", err)
	}
	body, _ := json.Marshal(enrollRequest{
		AppID:    appID,
		DeviceID: deviceID,
		Device:   device,
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return enrollResponse{}, fmt.Errorf("enroll request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := remoteGatewayHTTPClient(15 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return enrollResponse{}, fmt.Errorf("enroll: gateway unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return enrollResponse{}, fmt.Errorf("enroll: gateway returned %s", resp.Status)
	}
	var result enrollResponse
	if err := decodeGatewayAuthResponse(resp.Body, &result); err != nil {
		return enrollResponse{}, fmt.Errorf("enroll: bad response: %w", err)
	}
	if !result.OK {
		return enrollResponse{}, fmt.Errorf("enroll rejected: %s", result.Error)
	}
	if err := validateGatewayCredentials(result.AuthToken, result.RefreshToken, result.Email, true); err != nil {
		return enrollResponse{}, fmt.Errorf("enroll: %w", err)
	}
	return result, nil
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

func openBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
		hideConsole(cmd)
		return cmd.Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
