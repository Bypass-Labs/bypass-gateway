package dashboard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
)

func TestFeed_ClientReceivesNotification(t *testing.T) {
	feed := NewFeed()

	// Start an SSE server and client.
	srv := httptest.NewServer(feed)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"?tenant=acme", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}

	// Wait briefly for the client to register.
	time.Sleep(50 * time.Millisecond)

	// Send a notification.
	feed.Notify(audit.Record{
		ID:      "test-001",
		Tenant:  "acme",
		Verdict: "allow",
	})

	// Read from the response body.
	buf := make([]byte, 4096)
	n, err := resp.Body.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	got := string(buf[:n])
	if !strings.HasPrefix(got, "data: ") {
		t.Fatalf("expected SSE data prefix, got: %q", got)
	}
	if !strings.Contains(got, "test-001") {
		t.Errorf("expected record ID in SSE data, got: %q", got)
	}
}

func TestFeed_OnlyDeliversMatchingTenant(t *testing.T) {
	feed := NewFeed()
	acme := make(chan []byte, 1)
	globex := make(chan []byte, 1)
	feed.clients[acme] = "acme"
	feed.clients[globex] = "globex"

	feed.Notify(audit.Record{ID: "globex-001", Tenant: "globex"})

	select {
	case got := <-globex:
		if !strings.Contains(string(got), "globex-001") {
			t.Fatalf("globex event = %q", got)
		}
	default:
		t.Fatal("matching tenant did not receive notification")
	}
	select {
	case got := <-acme:
		t.Fatalf("other tenant received notification: %q", got)
	default:
	}
}

func TestFeed_RequiresTenant(t *testing.T) {
	feed := NewFeed()
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/feed", nil)
	res := httptest.NewRecorder()
	feed.ServeHTTP(res, req)
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusBadRequest)
	}
}

func TestFeed_NoClientsDoesNotBlock(t *testing.T) {
	feed := NewFeed()

	// Should not block or panic with no clients.
	done := make(chan struct{})
	go func() {
		feed.Notify(audit.Record{ID: "no-clients"})
		close(done)
	}()

	select {
	case <-done:
		// ok
	case <-time.After(1 * time.Second):
		t.Fatal("Notify blocked with no clients")
	}
}
