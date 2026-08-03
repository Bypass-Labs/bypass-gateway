package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestPolicySyncRefreshesExpiredToken is the regression for the "policy sync
// silently freezes after the hourly token expires" bug: syncOnce must refresh
// the auth token on a 401 and retry, so admin policy changes keep propagating.
func TestPolicySyncRefreshesExpiredToken(t *testing.T) {
	var policiesHits, refreshHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/policy-bundle":
			http.NotFound(w, r) // legacy-server compatibility path
		case "/api/client/refresh":
			refreshHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"auth_token":"new-token","refresh_token":"refresh-2"}`))
		case "/api/client/policies":
			policiesHits.Add(1)
			if got := r.URL.Query().Get("device_id"); got != "device-123" {
				t.Errorf("policy device_id = %q, want enrolled stable id", got)
			}
			if r.Header.Get("Authorization") != "Bearer new-token" {
				w.WriteHeader(http.StatusUnauthorized) // stale token
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"policies":[{"name":"analyst","mode":"block"}],"assigned_role":"analyst"}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	cfg := testAuthConfig(t, srv.URL) // Mode=org, AuthToken=old-token, RefreshToken=refresh-1
	pe := &PolicyEnforcer{cfg: cfg}

	pe.syncOnce()

	if got := len(pe.Policies()); got != 1 {
		t.Fatalf("policies after sync = %d, want 1 (refresh+retry should have succeeded)", got)
	}
	if got := cfg.GetAuthToken(); got != "new-token" {
		t.Fatalf("auth token = %q, want new-token (should have refreshed)", got)
	}
	if refreshHits.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", refreshHits.Load())
	}
	if policiesHits.Load() != 2 {
		t.Fatalf("policies calls = %d, want 2 (401 then retry)", policiesHits.Load())
	}
}

func TestPolicyEnforcerFailsClosedUntilFirstSuccessfulSync(t *testing.T) {
	var serverStatus atomic.Int64
	serverStatus.Store(http.StatusServiceUnavailable)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/client/policies" {
			http.NotFound(w, r)
			return
		}
		status := int(serverStatus.Load())
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"policies":[]}`))
	}))
	defer srv.Close()

	cfg := testAuthConfig(t, srv.URL)
	pe := NewPolicyEnforcer(cfg)
	pe.syncOnce()
	if got := pe.EvaluateProvider("api.openai.com", "OpenAI", "gpt-4", "/v1/chat/completions"); got == nil || !got.Blocked || got.Type != "policy_unavailable" {
		t.Fatalf("failed initial sync verdict = %+v", got)
	}
	if status := pe.Status(); status.Ready || status.SyncError == "" || !status.LastSyncedAt.IsZero() {
		t.Fatalf("failed sync status = %+v", status)
	}

	serverStatus.Store(http.StatusOK)
	pe.syncOnce()
	if got := pe.EvaluateProvider("api.openai.com", "OpenAI", "gpt-4", "/v1/chat/completions"); got != nil {
		t.Fatalf("successful empty-policy sync remained blocked: %+v", got)
	}
	if status := pe.Status(); !status.Ready || status.SyncError != "" || status.LastSyncedAt.IsZero() {
		t.Fatalf("successful sync status = %+v", status)
	}
}
