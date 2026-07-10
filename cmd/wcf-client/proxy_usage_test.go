package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestReportUsageUsesEnrolledDeviceID(t *testing.T) {
	previousVersion := version
	version = "1.2.3-test"
	t.Cleanup(func() { version = previousVersion })
	received := make(chan map[string]any, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/client/usage" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer access-token" {
			t.Errorf("authorization = %q", got)
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode usage: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- payload
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	cfg := &Config{
		Mode:         "org",
		TenantURL:    server.URL,
		AppID:        "app-id",
		DeviceID:     "stable-device-123",
		AuthToken:    "access-token",
		RefreshToken: "refresh-token",
		path:         filepath.Join(t.TempDir(), "config.json"),
	}
	proxy := &Proxy{cfg: cfg}
	proxy.reportUsageAsync(RequestEntry{
		RequestID:    "de305d5475b4431badb2eb6b9e546014",
		Provider:     "OpenAI",
		Host:         "api.openai.com",
		StatusCode:   200,
		Verdict:      "would_block",
		Detection:    "rule matched",
		MatchedRules: []string{"rule-1"},
	})

	select {
	case payload := <-received:
		if got := payload["device_id"]; got != "stable-device-123" {
			t.Fatalf("device_id = %v, want stable enrollment id", got)
		}
		if got := payload["request_id"]; got != "de305d54-75b4-431b-adb2-eb6b9e546014" {
			t.Fatalf("request_id = %v, want canonical gateway id", got)
		}
		if got := payload["version"]; got != "1.2.3-test" {
			t.Fatalf("version = %v", got)
		}
		if payload["verdict"] != "would_block" || payload["detection"] != "rule matched" {
			t.Fatalf("enforcement metadata = %+v", payload)
		}
	case <-time.After(time.Second):
		t.Fatal("usage report was not sent")
	}
}

func TestNormalizedUsageRequestIDNeverReturnsInvalidOrNilUUID(t *testing.T) {
	canonical := normalizedUsageRequestID("de305d5475b4431badb2eb6b9e546014")
	if canonical != "de305d54-75b4-431b-adb2-eb6b9e546014" {
		t.Fatalf("canonical id = %q", canonical)
	}
	for _, raw := range []string{"", "not-a-uuid", uuid.Nil.String()} {
		got := normalizedUsageRequestID(raw)
		parsed, err := uuid.Parse(got)
		if err != nil || parsed == uuid.Nil {
			t.Fatalf("normalizedUsageRequestID(%q) = %q, err=%v", raw, got, err)
		}
	}
}
