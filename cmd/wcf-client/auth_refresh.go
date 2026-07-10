// auth_refresh.go — context-aware token refresh and 401 auto-retry for
// org-mode client requests to the gateway.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// RefreshAuthContext refreshes the auth token using the refresh token, honoring
// ctx for cancellation/deadline. On success it rotates both tokens in cfg (the
// gateway may issue a new refresh token) and persists them.
func RefreshAuthContext(ctx context.Context, cfg *Config) error {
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
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := directTransport.RoundTrip(req)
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

// doClientRequestWithRefresh performs an authenticated request to the gateway,
// attaching the current auth token as a Bearer credential. On 401 it refreshes
// the token once and retries. body may be nil.
func doClientRequestWithRefresh(ctx context.Context, cfg *Config, method, url string, body []byte, contentType string) (*http.Response, error) {
	attempt := func() (*http.Response, error) {
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, r)
		if err != nil {
			return nil, err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		snap := cfg.Snapshot()
		if snap.AuthToken != "" {
			req.Header.Set("Authorization", "Bearer "+snap.AuthToken)
		}
		return directTransport.RoundTrip(req)
	}

	resp, err := attempt()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}
	// Token likely expired — refresh once and retry with the new token.
	resp.Body.Close()
	if rerr := RefreshAuthContext(ctx, cfg); rerr != nil {
		return nil, rerr
	}
	return attempt()
}
