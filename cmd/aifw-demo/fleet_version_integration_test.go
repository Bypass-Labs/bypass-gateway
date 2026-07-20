//go:build integration

package main

import (
	"context"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
)

func TestPGFleetRegistrationPersistsTrustedEnrollmentVersionWithoutLegacyEraseOrTelemetryOverwrite(t *testing.T) {
	_, store, _ := newPGDeviceRevocationTestStores(t)
	now := time.Now()
	device := &FleetDevice{
		DeviceID: "device-version", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "schema-one", Version: "1.0.15", EnrollmentVersion: "1.0.15", EnrolledAt: now, LastSeenAt: now,
	}
	if err := store.RegisterDevice(device); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.15" {
		t.Fatalf("initial PG registered enrollment version = %q, err=%v", got, err)
	}

	if err := store.RegisterDevice(&FleetDevice{
		DeviceID: "device-version", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "legacy-retry", EnrolledAt: now, LastSeenAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.15" {
		t.Fatalf("empty PG registration changed trusted enrollment version to %q, err=%v", got, err)
	}
	if err := store.RecordUsage(UsageEvent{
		DeviceID: "device-version", TenantID: "tenant-a",
		Version: "9.9.9", Timestamp: now.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "9.9.9" {
		t.Fatalf("PG telemetry display version = %q, err=%v", got, err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.15" {
		t.Fatalf("PG telemetry changed trusted enrollment version to %q, err=%v", got, err)
	}

	device.Version = "1.0.16"
	device.EnrollmentVersion = "1.0.16"
	device.Hostname = "schema-one-update"
	if err := store.RegisterDevice(device); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetDeviceEnrollmentVersionContext(t.Context(), "tenant-a", "device-version"); err != nil || got != "1.0.16" {
		t.Fatalf("updated PG registered enrollment version = %q, err=%v", got, err)
	}
}

func TestPGFleetEnrollmentVersionMigrationLeavesExistingRowsUntrusted(t *testing.T) {
	_, store, _ := newPGDeviceRevocationTestStores(t)
	db := store.db
	ctx := t.Context()
	if err := migrate.Down(ctx, db, 37); err != nil {
		t.Fatal(err)
	}
	migrationDown := true
	t.Cleanup(func() {
		if migrationDown {
			_ = migrate.Up(context.Background(), db, nil)
		}
	})
	// Migration 38 retains its additive column on Down for rollback safety.
	// Remove it explicitly to model a database that has genuinely never applied
	// v38, then insert a row whose display version could have come from usage.
	if _, err := db.ExecContext(ctx, `ALTER TABLE demo.fleet_devices DROP COLUMN IF EXISTS enrollment_version`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO demo.fleet_devices
		(device_id, hostname, tenant_id, app_id, version)
		VALUES ('pre-v38-device', 'pre-v38-host', 'tenant-a', 'app-a', '1.0.16')`); err != nil {
		t.Fatal(err)
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	migrationDown = false

	var displayVersion string
	var trustedVersion *string
	if err := db.QueryRowContext(ctx, `SELECT version, enrollment_version
		FROM demo.fleet_devices
		WHERE tenant_id = 'tenant-a' AND device_id = 'pre-v38-device'`).Scan(&displayVersion, &trustedVersion); err != nil {
		t.Fatal(err)
	}
	if displayVersion != "1.0.16" || trustedVersion != nil {
		t.Fatalf("migrated pre-v38 versions = display:%q trusted:%v, want display preserved and trusted NULL", displayVersion, trustedVersion)
	}
}
