package main

import "testing"

func TestSeedFleetActivityShowsOnlyQualifiedWebCaptureHealth(t *testing.T) {
	store := NewFleetStore()
	if err := seedFleetActivity(store, []demoEmployee{{
		Slug: "alice", Email: "alice@example.test", FullName: "Alice Example",
	}}); err != nil {
		t.Fatal(err)
	}

	events := store.RecentActivity("meridian", 100)
	if len(events) != 6 {
		t.Fatalf("seeded event count = %d, want 6", len(events))
	}

	wantProtocols := map[string]string{
		"OpenAI":    "chatgpt_web",
		"Anthropic": "claude_web",
		"Google":    "gemini_web",
	}
	for _, event := range events {
		wantProtocol := wantProtocols[event.Provider]
		if event.CaptureProtocol != wantProtocol {
			t.Errorf("%s capture protocol = %q, want %q", event.Provider, event.CaptureProtocol, wantProtocol)
		}
		if wantProtocol == "" {
			if event.CaptureRequestStatus != "" || event.CaptureResponseStatus != "" {
				t.Errorf("pending %s web transport unexpectedly advertises capture health: %+v", event.Provider, event)
			}
			continue
		}
		if event.CaptureRequestStatus != "parsed" || event.CaptureResponseStatus != "parsed" {
			t.Errorf("%s capture health = %q/%q, want parsed/parsed", event.Provider, event.CaptureRequestStatus, event.CaptureResponseStatus)
		}
	}
}
