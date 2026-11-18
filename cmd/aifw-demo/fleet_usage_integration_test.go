//go:build integration

package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
)

func TestPGFleetUsageReceiptsAreDurableAndDetectConflicts(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	if _, err := db.Exec(`TRUNCATE demo.fleet_activity_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`TRUNCATE demo.fleet_usage_receipts`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_activity_events`) })
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_usage_receipts`) })

	store := NewPGFleetStore(db)
	event := UsageEvent{
		RequestID:    "c56a4180-65aa-42ec-a945-5fd21dec0538",
		DeviceID:     "device-123",
		TenantID:     "tenant-a",
		Timestamp:    time.Now().UTC(),
		Provider:     "OpenAI",
		Host:         "api.openai.com",
		Version:      "1.2.3",
		InputTokens:  7,
		OutputTokens: 9,
		TotalTokens:  16,
	}
	if err := store.RecordUsageContext(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordUsageContext(context.Background(), event); err != nil {
		t.Fatalf("identical retry: %v", err)
	}

	restarted := NewPGFleetStore(db)
	if err := restarted.RecordUsageContext(context.Background(), event); err != nil {
		t.Fatalf("retry after restart: %v", err)
	}
	devices := restarted.Devices("tenant-a")
	if len(devices) != 1 || devices[0].TotalRequests != 1 || devices[0].TotalTokensIn != 7 ||
		devices[0].TotalTokensOut != 9 || devices[0].Version != "1.2.3" {
		t.Fatalf("durable counters = %+v", devices)
	}
	events, err := restarted.RecentActivityContext(context.Background(), "tenant-a", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].RequestID != event.RequestID ||
		events[0].Provider != event.Provider || events[0].Source != "unknown" {
		t.Fatalf("durable cross-replica Activity = %+v", events)
	}
	filtered, total := filterRecentActivity(
		events, 10, 0, "openai", "", "", "unknown", "ok", "", "", event.RequestID,
	)
	if total != 1 || len(filtered) != 1 || filtered[0].DeviceID != event.DeviceID {
		t.Fatalf("durable filtered Activity = total %d events %+v", total, filtered)
	}
	if tenantB, err := restarted.RecentActivityContext(context.Background(), "tenant-b", 10); err != nil || len(tenantB) != 0 {
		t.Fatalf("cross-tenant durable Activity = %+v, err=%v", tenantB, err)
	}

	conflict := event
	conflict.TotalTokens++
	if err := restarted.RecordUsageContext(context.Background(), conflict); !errors.Is(err, errUsageConflict) {
		t.Fatalf("conflicting retry error = %v, want %v", err, errUsageConflict)
	}
	var receipts int
	if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_usage_receipts
		WHERE tenant_id = $1 AND request_id = $2`, event.TenantID, event.RequestID).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	if receipts != 1 {
		t.Fatalf("receipt count = %d, want 1", receipts)
	}
}

func TestPGFleetUsageRetryBackfillsPreActivityReceipt(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	if _, err := db.Exec(`TRUNCATE demo.fleet_activity_events, demo.fleet_usage_receipts`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`TRUNCATE demo.fleet_activity_events, demo.fleet_usage_receipts`)
	})

	event := UsageEvent{
		RequestID: "6fd15d91-ae14-4b7e-b73a-42da4f1021de",
		DeviceID:  "device-123",
		TenantID:  "tenant-a",
		Source:    "extension",
		Timestamp: time.Now().UTC(),
		Provider:  "Google Gemini",
		Host:      "gemini.google.com",
		Path:      "/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate",
	}
	fingerprint := usageFingerprint(event)
	if _, err := db.Exec(`INSERT INTO demo.fleet_usage_receipts
		(tenant_id, request_id, device_id, payload_hash, recorded_at)
		VALUES ($1, $2, $3, $4, $5)`,
		event.TenantID, event.RequestID, event.DeviceID, fingerprint[:], event.Timestamp,
	); err != nil {
		t.Fatal(err)
	}

	store := NewPGFleetStore(db)
	accepted, err := store.RecordUsageAcceptedContext(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	if accepted {
		t.Fatal("pre-Activity duplicate was counted as newly accepted")
	}
	events, err := store.RecentActivityContext(context.Background(), event.TenantID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].RequestID != event.RequestID ||
		events[0].Path != event.Path || events[0].Source != "extension" {
		t.Fatalf("backfilled durable Activity = %+v", events)
	}
	devices := store.Devices(event.TenantID)
	if len(devices) != 1 || devices[0].TotalRequests != 0 {
		t.Fatalf("backfill changed fleet counters = %+v", devices)
	}
}

func TestPGFleetActivitySeedsAreDurableAndIdempotent(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	store := NewPGFleetStore(db)
	events := []UsageEvent{
		{
			RequestID: "00000000-0000-4000-8000-000000000901",
			DeviceID:  "seed-device-1",
			TenantID:  "tenant-seed",
			Source:    "extension",
			Timestamp: time.Unix(901, 0).UTC(),
			Provider:  "Google Gemini",
		},
		{
			RequestID: "00000000-0000-4000-8000-000000000902",
			DeviceID:  "seed-device-2",
			TenantID:  "tenant-seed",
			Source:    "windows",
			Timestamp: time.Unix(902, 0).UTC(),
			Provider:  "Anthropic",
		},
	}
	if err := store.SeedActivityEvents(events); err != nil {
		t.Fatal(err)
	}
	if err := NewPGFleetStore(db).SeedActivityEvents(events); err != nil {
		t.Fatalf("idempotent seed after restart: %v", err)
	}
	got, err := NewPGFleetStore(db).RecentActivityContext(context.Background(), "tenant-seed", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].RequestID != events[1].RequestID || got[1].RequestID != events[0].RequestID {
		t.Fatalf("durable seeded Activity = %+v", got)
	}
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_activity_events
		WHERE tenant_id = 'tenant-seed'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("seeded Activity count = %d, want 2", count)
	}
}

func TestPGFleetActivityRetentionIsExactAndTenantScoped(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	if _, err := db.Exec(`
		INSERT INTO demo.fleet_activity_events
			(tenant_id, request_id, device_id, observed_at, source, event_payload)
		SELECT 'tenant-a',
		       ('00000000-0000-4000-8000-' || lpad(i::text, 12, '0'))::uuid,
		       'retention-device',
		       to_timestamp(i),
		       'extension',
		       jsonb_build_object(
		         'request_id', '00000000-0000-4000-8000-' || lpad(i::text, 12, '0'),
		         'device_id', 'retention-device',
		         'tenant_id', 'tenant-a',
		         'source', 'extension',
		         'timestamp', to_timestamp(i)
		       )
		FROM generate_series(1, $1) AS i`,
		maxFleetEvents,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		INSERT INTO demo.fleet_activity_events
			(tenant_id, request_id, device_id, observed_at, source, event_payload)
		VALUES (
		  'tenant-b',
		  '00000000-0000-4000-8000-000000000001',
		  'other-tenant-device',
		  to_timestamp(1),
		  'extension',
		  '{"request_id":"00000000-0000-4000-8000-000000000001","device_id":"other-tenant-device","tenant_id":"tenant-b","source":"extension"}'
		)`,
	); err != nil {
		t.Fatal(err)
	}

	event := UsageEvent{
		RequestID: "ffffffff-ffff-4fff-8fff-ffffffffffff",
		DeviceID:  "retention-device",
		TenantID:  "tenant-a",
		Source:    "extension",
		Timestamp: time.Unix(maxFleetEvents+1, 0).UTC(),
		Provider:  "Google Gemini",
	}
	if err := NewPGFleetStore(db).RecordUsageContext(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	for tenantID, want := range map[string]int{"tenant-a": maxFleetEvents, "tenant-b": 1} {
		var got int
		if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_activity_events
			WHERE tenant_id = $1`, tenantID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%s Activity count = %d, want %d", tenantID, got, want)
		}
	}
	var oldestExists bool
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM demo.fleet_activity_events
		WHERE tenant_id = 'tenant-a'
		  AND request_id = '00000000-0000-4000-8000-000000000001'
	)`).Scan(&oldestExists); err != nil {
		t.Fatal(err)
	}
	if oldestExists {
		t.Fatal("oldest tenant-a Activity event survived the exact retention boundary")
	}
	var newestExists bool
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM demo.fleet_activity_events
		WHERE tenant_id = 'tenant-a' AND request_id = $1
	)`, event.RequestID).Scan(&newestExists); err != nil {
		t.Fatal(err)
	}
	if !newestExists {
		t.Fatalf("newest tenant-a Activity event %s was pruned", event.RequestID)
	}
}

func TestPGFleetUsageReceiptMigrationDownAndUp(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	ctx := context.Background()
	if err := migrate.Down(ctx, db, 26); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := db.QueryRow(`SELECT to_regclass('demo.fleet_usage_receipts') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("fleet_usage_receipts exists after migration down")
	}
	if err := db.QueryRow(`SELECT to_regclass('demo.fleet_activity_events') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("fleet_activity_events exists after migration down")
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT to_regclass('demo.fleet_usage_receipts') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("fleet_usage_receipts missing after migration up")
	}
	if err := db.QueryRow(`SELECT to_regclass('demo.fleet_activity_events') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("fleet_activity_events missing after migration up")
	}
	if _, err := db.Exec(`INSERT INTO demo.fleet_usage_receipts
		(tenant_id, request_id, device_id, payload_hash)
		VALUES ('tenant-a', '00000000-0000-0000-0000-000000000001', 'device-123', decode('00', 'hex'))`); err == nil {
		t.Fatal("database accepted a receipt with a non-SHA-256 payload hash")
	}
	if _, err := db.Exec(`INSERT INTO demo.fleet_activity_events
		(tenant_id, request_id, device_id, observed_at, source, event_payload)
		VALUES ('tenant-a', '00000000-0000-4000-8000-000000000001', 'device-123', now(), 'forged', '{}'::jsonb)`); err == nil {
		t.Fatal("database accepted an invalid fleet Activity source")
	}
	if _, err := db.Exec(`INSERT INTO demo.fleet_activity_events
		(tenant_id, request_id, device_id, observed_at, source, event_payload)
		VALUES ('tenant-a', '00000000-0000-4000-8000-000000000002', 'device-123', now(), 'extension', '[]'::jsonb)`); err == nil {
		t.Fatal("database accepted a non-object fleet Activity payload")
	}
}

// Old durable demo IDs must not leave all Activity outside the dashboard window.
func TestPGMeridianSeedRefreshesOnlyDemoFixtures(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	if _, err := db.Exec(`TRUNCATE demo.fleet_usage_receipts`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_usage_receipts`) })
	store := NewPGFleetStore(db)
	employees := make([]demoEmployee, 24)
	for i := range employees {
		employees[i] = demoEmployee{Slug: fmt.Sprintf("demo-%d", i), FullName: fmt.Sprintf("Demo Person %d", i), Email: fmt.Sprintf("demo-%d@example.test", i)}
	}
	if err := seedFleetActivity(store, employees); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, 0, -120)
	if _, err := db.Exec(`UPDATE demo.fleet_activity_events SET observed_at=$1 WHERE tenant_id='meridian'`, old); err != nil {
		t.Fatal(err)
	}
	real := UsageEvent{RequestID: "aaaaaaaa-0000-4000-8000-000000000001", DeviceID: "actual-device", TenantID: "meridian", Source: "windows", Timestamp: old, Provider: "Actual provider", TotalTokens: 17}
	other := UsageEvent{RequestID: "00000000-0000-4000-8000-000000000001", DeviceID: "seed-device-01", TenantID: "another-tenant", Source: "extension", Timestamp: old, Provider: "Other tenant"}
	if err := store.RecordUsage(real); err != nil {
		t.Fatal(err)
	}
	if err := store.SeedActivityEvents([]UsageEvent{other}); err != nil {
		t.Fatal(err)
	}
	if err := seedFleetActivity(NewPGFleetStore(db), employees); err != nil {
		t.Fatal(err)
	}
	events, err := store.RecentActivityContext(context.Background(), "meridian", maxFleetEvents)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 211 {
		t.Fatalf("event count=%d, want 210 fixtures and one genuine event", len(events))
	}
	days := map[string]bool{}
	fixtureRequests, fixtureTokens := 0, 0
	for _, event := range events {
		if event.RequestID == real.RequestID {
			if event.Provider != real.Provider || !event.Timestamp.Equal(old.Truncate(time.Microsecond)) || event.TotalTokens != real.TotalTokens {
				t.Fatalf("genuine event changed: %+v", event)
			}
			continue
		}
		if event.Timestamp.Before(time.Now().AddDate(0, 0, -30)) {
			t.Fatalf("demo event remains outside the 30-day window: %s", event.Timestamp)
		}
		days[event.Timestamp.UTC().Format("2006-01-02")] = true
		fixtureRequests++
		fixtureTokens += event.TotalTokens
	}
	if len(days) < 28 {
		t.Fatalf("demo spans %d dates, want a populated 30-day trend", len(days))
	}
	devices, err := store.DevicesContext(context.Background(), "meridian")
	if err != nil {
		t.Fatal(err)
	}
	requests, tokens := 0, 0
	for _, device := range devices {
		if device.AppID == "meridian-demo" {
			requests += device.TotalRequests
			tokens += device.TotalTokensIn + device.TotalTokensOut
		}
	}
	if requests != fixtureRequests || tokens != fixtureTokens {
		t.Fatalf("demo device totals=%d/%d, activity=%d/%d", requests, tokens, fixtureRequests, fixtureTokens)
	}
	otherEvents, err := store.RecentActivityContext(context.Background(), other.TenantID, 10)
	if err != nil || len(otherEvents) != 1 || !otherEvents[0].Timestamp.Equal(old.Truncate(time.Microsecond)) || otherEvents[0].Provider != other.Provider {
		t.Fatalf("other tenant changed: %+v, %v", otherEvents, err)
	}
}

func TestPGMeridianSeedPreservesRequestIDCollisions(t *testing.T) {
	for _, tc := range []struct {
		name, tenant, device string
		receipt              bool
	}{
		{"real device", "meridian", "actual-device", false},
		{"genuine receipt", "meridian", "seed-device-01", true},
		{"other tenant", "another-tenant", "seed-device-01", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, db := newPGRefreshTestStore(t)
			if _, err := db.Exec(`TRUNCATE demo.fleet_usage_receipts`); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_usage_receipts`) })
			store := NewPGFleetStore(db)
			original := UsageEvent{RequestID: "00000000-0000-4000-8000-000000000001", DeviceID: tc.device, TenantID: tc.tenant, Source: "windows", Timestamp: time.Now().UTC().AddDate(0, 0, -120).Truncate(time.Microsecond), Provider: "Original", InputTokens: 17, TotalTokens: 17}
			var err error
			if tc.receipt {
				err = store.RecordUsage(original)
			} else {
				err = store.SeedActivityEvents([]UsageEvent{original})
			}
			if err != nil {
				t.Fatal(err)
			}
			replacement := original
			replacement.DeviceID, replacement.Provider, replacement.Timestamp = "seed-device-01", "Fixture", time.Now()
			if err := store.SeedActivityEvents([]UsageEvent{replacement}); err != nil {
				t.Fatal(err)
			}
			events, err := store.RecentActivityContext(context.Background(), tc.tenant, 10)
			if err != nil || len(events) != 1 || events[0].Provider != original.Provider || !events[0].Timestamp.Equal(original.Timestamp) {
				t.Fatalf("non-fixture event overwritten: %+v, %v", events, err)
			}
		})
	}
}
