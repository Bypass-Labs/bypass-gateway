//go:build integration

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
)

func TestPGFleetUsageReceiptsAreDurableAndDetectConflicts(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	if _, err := db.Exec(`TRUNCATE demo.fleet_usage_receipts`); err != nil {
		t.Fatal(err)
	}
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
	if events := restarted.RecentActivity("tenant-a", 10); len(events) != 0 {
		t.Fatalf("durable duplicate was appended to restarted process buffer: %+v", events)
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
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT to_regclass('demo.fleet_usage_receipts') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Fatal("fleet_usage_receipts missing after migration up")
	}
	if _, err := db.Exec(`INSERT INTO demo.fleet_usage_receipts
		(tenant_id, request_id, device_id, payload_hash)
		VALUES ('tenant-a', '00000000-0000-0000-0000-000000000001', 'device-123', decode('00', 'hex'))`); err == nil {
		t.Fatal("database accepted a receipt with a non-SHA-256 payload hash")
	}
}
