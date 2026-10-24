package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRequestHistorySurvivesRestartWithoutConversationSecrets(t *testing.T) {
	cfg := testAuthConfig(t, "https://gateway.example")
	log := &RequestLog{}
	log.initHistory(cfg)
	entry := RequestEntry{Timestamp: time.Now(), Host: "gemini.google.com", Provider: "Gemini", Method: "POST", Path: "/secret-path?token=private", FullURL: "https://private", RequestBody: "secret-prompt", ResponseBody: "secret-response", UserPrompt: "secret-prompt", AIResponse: "secret-response", RequestHeaders: map[string]string{"Authorization": "secret-token"}, Action: "blocked", Verdict: "block", Detection: "private-match", IsConversation: true, PolicyRole: "engineering", RequestID: "request-one"}
	log.Add(entry)
	if err := log.flushHistory(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(log.historyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-", "private", "Authorization"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("history leaked %q", secret)
		}
	}
	info, err := os.Stat(log.historyPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatal("history is not private")
	}
	restored := &RequestLog{}
	restored.initHistory(cfg)
	entries := restored.Recent(10)
	if len(entries) != 1 || entries[0].RequestID != "request-one" || entries[0].PolicyRole != "engineering" || !entries[0].HistoryMetadataOnly || !usageReportRelevant(entries[0]) {
		t.Fatalf("lost metadata: %+v", entries)
	}
	cfg.CompleteOrgEnrollment("https://other.example", "another-tenant", "another-app", "token", "refresh", "other@example.com")
	if len(restored.Recent(10)) != 0 {
		t.Fatal("history crossed tenant boundary")
	}
}

func TestRequestHistoryBoundsRetentionAndRejectsForeignScope(t *testing.T) {
	cfg := testAuthConfig(t, "https://gateway.example")
	log := &RequestLog{}
	log.initHistory(cfg)
	log.Add(RequestEntry{Timestamp: time.Now().Add(-8 * 24 * time.Hour), Action: "direct"})
	log.Begin(RequestEntry{Timestamp: time.Now(), Action: "pending"})
	if err := log.flushHistory(); err != nil {
		t.Fatal(err)
	}
	restored := &RequestLog{}
	restored.initHistory(cfg)
	if len(restored.Recent(10)) != 0 {
		t.Fatal("expired or unfinished entry restored")
	}
	for range maxRequestLog + 5 {
		log.Add(RequestEntry{Timestamp: time.Now(), Action: "direct"})
	}
	if err := log.flushHistory(); err != nil {
		t.Fatal(err)
	}
	restored = &RequestLog{}
	restored.initHistory(cfg)
	if len(restored.Recent(maxRequestLog+5)) != maxRequestLog {
		t.Fatal("history bound not preserved")
	}
	cfg.SetAuth("new-access", "new-refresh", "different@example.com")
	restored = &RequestLog{}
	restored.initHistory(cfg)
	if len(restored.Recent(10)) != 0 {
		t.Fatal("history crossed identity boundary")
	}
	// Windows symlink creation needs a privilege this unprivileged test does not request.
	if runtime.GOOS == "windows" {
		return
	}
	// A substituted symlink must never import another file as request history.
	path := filepath.Join(t.TempDir(), "client-config.json")
	cfg.path = path
	if err := os.Symlink(log.historyPath, filepath.Join(filepath.Dir(path), "recent-requests.json")); err != nil {
		t.Fatal(err)
	}
	restored = &RequestLog{}
	restored.initHistory(cfg)
	if len(restored.Recent(10)) != 0 {
		t.Fatal("followed substituted history symlink")
	}
}

func TestRequestHistoryDropsPreviousTenantInFlightCompletion(t *testing.T) {
	cfg := testAuthConfig(t, "https://gateway.example")
	log := &RequestLog{}
	log.initHistory(cfg)
	old := RequestEntry{Timestamp: time.Now(), Action: "pending", RequestID: "previous-tenant"}
	handle := log.Begin(old)
	cfg.CompleteOrgEnrollment("https://new.example", "new-tenant", "new-app", "access", "refresh", "new@example.com")
	old.Action = "direct"
	log.Complete(handle, old)
	if len(log.Recent(10)) != 0 {
		t.Fatal("old request completion entered the new tenant's history")
	}
	if err := log.flushHistory(); err != nil {
		t.Fatal(err)
	}
}
