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
	"strings"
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
	AppID  string     `json:"app_id"`
	Device DeviceInfo `json:"device"`
}

// Enroll validates the App ID against the gateway and receives auth tokens.
// The App ID + device info IS the authentication — no separate browser
// login is needed. The server derives the employee identity from device info.
func Enroll(cfg *Config) error {
	device := CollectDeviceInfo()
	slog.Info("device_info",
		"hostname", device.Hostname,
		"os", device.OS,
		"os_version", device.OSVersion,
		"username", device.Username,
		"domain", device.Domain,
		"entra_joined", device.EntraJoined,
		"upn", device.UPN)

	url := strings.TrimRight(cfg.GetTenantURL(), "/") + "/api/client/enroll"
	body, _ := json.Marshal(enrollRequest{
		AppID:  cfg.GetAppID(),
		Device: device,
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("enroll request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("enroll: gateway unreachable: %w", err)
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	var result enrollResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return fmt.Errorf("enroll: bad response: %w", err)
	}
	if !result.OK {
		return fmt.Errorf("enroll rejected: %s", result.Error)
	}

	// Store auth tokens from enrollment — no separate login step needed.
	if result.AuthToken != "" {
		cfg.SetAuth(result.AuthToken, result.RefreshToken, result.Email)
	}

	slog.Info("enrolled",
		"tenant", cfg.GetTenantURL(),
		"email", result.Email,
		"authenticated", result.AuthToken != "")
	return nil
}

// LoginViaGateway opens the browser to the gateway's login page, which
// will redirect back to the client's callback endpoint with a Firebase token.
// Used for org mode (includes App ID in the URL). state is a single-use token
// embedded in the callback URL so handleAuthCallback can reject CSRF/replay.
func LoginViaGateway(cfg *Config, state string) error {
	callbackURL := fmt.Sprintf("http://%s/auth/callback?state=%s", cfg.DashboardAddr, neturl.QueryEscape(state))
	q := neturl.Values{}
	q.Set("callback", callbackURL)
	q.Set("app_id", cfg.GetAppID())
	loginURL := strings.TrimRight(cfg.GetTenantURL(), "/") + "/login?" + q.Encode()

	slog.Info("opening_browser", "url", loginURL)
	return openBrowser(loginURL)
}

// LoginSelfServe opens the browser to the gateway's login page for
// self-serve Firebase authentication. No App ID is required — the user
// authenticates directly and the Firebase token is stored locally. state is a
// single-use token embedded in the callback URL (see LoginViaGateway).
func LoginSelfServe(cfg *Config, state string) error {
	callbackURL := fmt.Sprintf("http://%s/auth/callback?state=%s", cfg.DashboardAddr, neturl.QueryEscape(state))
	gateway := strings.TrimRight(cfg.EffectiveGateway(), "/")
	q := neturl.Values{}
	q.Set("callback", callbackURL)
	loginURL := gateway + "/login?" + q.Encode()

	slog.Info("opening_browser_selfserve", "url", loginURL)
	return openBrowser(loginURL)
}

// ExchangeToken sends a Firebase ID token to the gateway and gets back
// a WCF auth token for ongoing API use.
func ExchangeToken(cfg *Config, firebaseToken string) error {
	url := strings.TrimRight(cfg.GetTenantURL(), "/") + "/api/client/token"
	body, _ := json.Marshal(map[string]string{
		"app_id":         cfg.GetAppID(),
		"firebase_token": firebaseToken,
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("token exchange: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("token exchange: %w", err)
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("token exchange: gateway returned %s", resp.Status)
	}
	var result tokenResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return fmt.Errorf("token exchange: bad response: %w", err)
	}
	if result.Error != "" {
		return fmt.Errorf("token exchange: %s", result.Error)
	}
	if result.AuthToken == "" {
		return fmt.Errorf("token exchange: gateway returned no auth token")
	}

	cfg.SetAuth(result.AuthToken, result.RefreshToken, result.Email)
	return cfg.Save()
}

// RefreshAuth refreshes the auth token using the refresh token.
func RefreshAuth(cfg *Config) error {
	if cfg.GetRefreshToken() == "" {
		return fmt.Errorf("no refresh token")
	}
	url := strings.TrimRight(cfg.GetTenantURL(), "/") + "/api/client/refresh"
	body, _ := json.Marshal(map[string]string{
		"app_id":        cfg.GetAppID(),
		"refresh_token": cfg.GetRefreshToken(),
	})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("refresh: gateway returned %s", resp.Status)
	}
	var result tokenResponse
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	if result.Error != "" {
		return fmt.Errorf("refresh: %s", result.Error)
	}
	if result.AuthToken == "" {
		return fmt.Errorf("refresh: gateway returned no auth token")
	}
	newRefresh := result.RefreshToken
	if newRefresh == "" {
		newRefresh = cfg.GetRefreshToken()
	}
	cfg.SetAuth(result.AuthToken, newRefresh, cfg.GetEmail())
	return cfg.Save()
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
