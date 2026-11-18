package main

import (
	"fmt"
	"testing"
	"time"
)

func TestSeedFleetActivityPopulatesConsistentThirtyDayDataset(t *testing.T) {
	store := NewFleetStore()
	employees := make([]demoEmployee, 24)
	for i := range employees {
		employees[i] = demoEmployee{Slug: fmt.Sprintf("person-%d", i), FullName: fmt.Sprintf("Person %d", i)}
	}
	if err := seedFleetActivity(store, employees); err != nil {
		t.Fatal(err)
	}
	events := store.RecentActivity("meridian", maxFleetEvents)
	if len(events) != 210 {
		t.Fatalf("events=%d, want 210", len(events))
	}
	days, providers, people, sources := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	blocked, credentials, tokens := 0, 0, 0
	for _, event := range events {
		if event.Timestamp.Before(time.Now().Add(-30*24*time.Hour)) || event.Timestamp.After(time.Now()) {
			t.Fatalf("event outside displayed window: %s", event.Timestamp)
		}
		days[event.Timestamp.Format("2006-01-02")] = true
		providers[event.Provider], people[event.Username], sources[event.Source] = true, true, true
		tokens += event.TotalTokens
		if event.Verdict == "block" {
			blocked++
			if event.StatusCode != 403 || event.TotalTokens != 0 || event.AIResponse != "" || event.Detection == "" || event.CaptureResponseStatus != "" {
				t.Fatalf("blocked demo request implies an upstream response: %+v", event)
			}
		}
		if event.Detection == "Secrets & credentials" {
			credentials++
		}
	}
	if len(days) < 28 || len(providers) != 6 || len(people) != 24 || len(sources) != 4 || blocked != 21 || credentials != 11 {
		t.Fatalf("incomplete dataset: days=%d providers=%d people=%d sources=%d blocked=%d credentials=%d", len(days), len(providers), len(people), len(sources), blocked, credentials)
	}
	requests, deviceTokens := 0, 0
	for _, device := range store.Devices("meridian") {
		requests += device.TotalRequests
		deviceTokens += device.TotalTokensIn + device.TotalTokensOut
	}
	if requests != len(events) || deviceTokens != tokens {
		t.Fatalf("device counts=%d/%d, events=%d/%d", requests, deviceTokens, len(events), tokens)
	}
}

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
