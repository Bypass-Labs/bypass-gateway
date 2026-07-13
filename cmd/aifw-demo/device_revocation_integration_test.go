//go:build integration

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
)

func newPGDeviceRevocationTestStores(t *testing.T) (*demoServer, *FleetStore, *RefreshStore) {
	t.Helper()
	refreshStore, db := newPGRefreshTestStore(t)
	if _, err := db.Exec(`TRUNCATE demo.fleet_devices`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_devices`) })
	fleetStore := NewPGFleetStore(db)
	return &demoServer{rt: &demoRuntime{fleetStore: fleetStore, refreshStore: refreshStore}}, fleetStore, refreshStore
}

func TestPGDeviceRevocationIsDurableAndCrossTenantSafe(t *testing.T) {
	srv, fleetStore, refreshStore := newPGDeviceRevocationTestStores(t)
	ctx := context.Background()
	now := time.Now()
	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		if err := fleetStore.RegisterDevice(&FleetDevice{
			DeviceID: "shared-device", TenantID: tenantID, AppID: "app-" + tenantID,
			Hostname: tenantID, EnrolledAt: now, LastSeenAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	refreshA, err := refreshStore.Store("app-tenant-a", "user@example.com", "tenant-a", "shared-device", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	refreshB, err := refreshStore.Store("app-tenant-b", "user@example.com", "tenant-b", "shared-device", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}

	revoked, err := srv.revokeClientDevice(ctx, "tenant-a", "shared-device")
	if err != nil || !revoked {
		t.Fatalf("revoke tenant-a: revoked=%v err=%v", revoked, err)
	}
	restartedFleet := NewPGFleetStore(fleetStore.db)
	restartedRefresh := NewPGRefreshStore(refreshStore.db)
	if restartedFleet.HasDevice("tenant-a", "shared-device") {
		t.Fatal("revoked tenant-a device became active after store restart")
	}
	if !restartedFleet.HasDevice("tenant-b", "shared-device") {
		t.Fatal("tenant-b device was revoked through tenant-a")
	}
	if got := restartedFleet.Devices("tenant-a"); len(got) != 0 {
		t.Fatalf("revoked device remains in active PG fleet: %+v", got)
	}
	if got := restartedFleet.Devices("tenant-b"); len(got) != 1 {
		t.Fatalf("tenant-b active PG devices = %d, want 1", len(got))
	}
	if err := restartedFleet.RegisterDevice(&FleetDevice{
		DeviceID: "shared-device", TenantID: "tenant-a", AppID: "app-tenant-a",
		Hostname: "revive", EnrolledAt: now, LastSeenAt: now,
	}); !errors.Is(err, errDeviceRevoked) {
		t.Fatalf("PG re-enrollment error = %v, want %v", err, errDeviceRevoked)
	}
	restartedFleet.RecordUsage(UsageEvent{
		DeviceID: "shared-device", TenantID: "tenant-a", Hostname: "telemetry-revive",
		Timestamp: now.Add(time.Minute), InputTokens: 10,
	})
	if events := restartedFleet.RecentActivity("tenant-a", 10); len(events) != 0 {
		t.Fatalf("revoked PG device telemetry was accepted: %+v", events)
	}
	if _, _, err := restartedRefresh.Rotate(ctx, refreshA, "app-tenant-a", "shared-device"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("tenant-a revoked refresh error = %v", err)
	}
	if _, _, err := restartedRefresh.Rotate(ctx, refreshB, "app-tenant-b", "shared-device"); err != nil {
		t.Fatalf("tenant-b refresh was revoked through tenant-a: %v", err)
	}

	var activeA, activeB int
	if err := refreshStore.db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens
		WHERE tenant_id = 'tenant-a' AND revoked_at IS NULL`).Scan(&activeA); err != nil {
		t.Fatal(err)
	}
	if err := refreshStore.db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens
		WHERE tenant_id = 'tenant-b' AND revoked_at IS NULL`).Scan(&activeB); err != nil {
		t.Fatal(err)
	}
	if activeA != 0 || activeB == 0 {
		t.Fatalf("active refresh rows tenant-a/tenant-b = %d/%d", activeA, activeB)
	}
}

func TestPGDeviceRevocationRollsBackFleetWhenRefreshRevocationFails(t *testing.T) {
	srv, fleetStore, refreshStore := newPGDeviceRevocationTestStores(t)
	ctx := context.Background()
	now := time.Now()
	if err := fleetStore.RegisterDevice(&FleetDevice{
		DeviceID: "device-123", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "host", EnrolledAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	refreshToken, err := refreshStore.Store("app-a", "user@example.com", "tenant-a", "device-123", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := refreshStore.db.Exec(`ALTER TABLE demo.refresh_tokens
		ADD CONSTRAINT refresh_test_reject_device_revoke CHECK (revoked_at IS NULL)`); err != nil {
		t.Fatal(err)
	}
	constraintPresent := true
	t.Cleanup(func() {
		if constraintPresent {
			_, _ = refreshStore.db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT IF EXISTS refresh_test_reject_device_revoke`)
		}
	})

	if revoked, err := srv.revokeClientDevice(ctx, "tenant-a", "device-123"); err == nil || revoked {
		t.Fatalf("revocation with rejected refresh update = %v, err=%v", revoked, err)
	}
	if !fleetStore.HasDevice("tenant-a", "device-123") {
		t.Fatal("failed refresh revocation left fleet device revoked")
	}
	if _, replacement, err := refreshStore.Rotate(ctx, refreshToken, "app-a", "device-123"); err != nil || replacement == "" {
		t.Fatalf("failed revocation mutated refresh token: replacement=%q err=%v", replacement, err)
	}
	if _, err := refreshStore.db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT refresh_test_reject_device_revoke`); err != nil {
		t.Fatal(err)
	}
	constraintPresent = false
}

func TestPGDeviceRevocationSerializesWithIssuanceAndRotation(t *testing.T) {
	srv, fleetStore, refreshStore := newPGDeviceRevocationTestStores(t)
	ctx := context.Background()

	for i := range 8 {
		deviceID := fmt.Sprintf("device-issue-%02d", i)
		if err := fleetStore.RegisterDevice(&FleetDevice{
			DeviceID: deviceID, TenantID: "tenant-a", AppID: "app-a",
			Hostname: "host", EnrolledAt: time.Now(), LastSeenAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		storeResult := make(chan error, 1)
		revokeResult := make(chan error, 1)
		go func() {
			<-start
			_, err := refreshStore.Store("app-a", "user@example.com", "tenant-a", deviceID, []string{"user"})
			storeResult <- err
		}()
		go func() {
			<-start
			revoked, err := srv.revokeClientDevice(ctx, "tenant-a", deviceID)
			if err == nil && !revoked {
				err = errors.New("device unexpectedly absent during revoke")
			}
			revokeResult <- err
		}()
		close(start)
		storeErr, revokeErr := <-storeResult, <-revokeResult
		if storeErr != nil && !errors.Is(storeErr, errDeviceRevoked) {
			t.Fatalf("issuance race %s: %v", deviceID, storeErr)
		}
		if revokeErr != nil {
			t.Fatalf("revocation race %s: %v", deviceID, revokeErr)
		}
		assertNoActiveDeviceRefreshRows(t, refreshStore, "tenant-a", deviceID)
	}

	for i := range 8 {
		deviceID := fmt.Sprintf("device-rotate-%02d", i)
		if err := fleetStore.RegisterDevice(&FleetDevice{
			DeviceID: deviceID, TenantID: "tenant-a", AppID: "app-a",
			Hostname: "host", EnrolledAt: time.Now(), LastSeenAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		first, err := refreshStore.Store("app-a", "user@example.com", "tenant-a", deviceID, []string{"user"})
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		rotateResult := make(chan error, 1)
		revokeResult := make(chan error, 1)
		go func() {
			<-start
			_, _, err := refreshStore.Rotate(ctx, first, "app-a", deviceID)
			rotateResult <- err
		}()
		go func() {
			<-start
			revoked, err := srv.revokeClientDevice(ctx, "tenant-a", deviceID)
			if err == nil && !revoked {
				err = errors.New("device unexpectedly absent during revoke")
			}
			revokeResult <- err
		}()
		close(start)
		rotateErr, revokeErr := <-rotateResult, <-revokeResult
		if rotateErr != nil && !errors.Is(rotateErr, errInvalidRefreshToken) {
			t.Fatalf("rotation race %s: %v", deviceID, rotateErr)
		}
		if revokeErr != nil {
			t.Fatalf("revocation race %s: %v", deviceID, revokeErr)
		}
		assertNoActiveDeviceRefreshRows(t, refreshStore, "tenant-a", deviceID)
	}
}

func assertNoActiveDeviceRefreshRows(t *testing.T, store *RefreshStore, tenantID, deviceID string) {
	t.Helper()
	var active int
	if err := store.db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens
		WHERE tenant_id = $1 AND device_id = $2 AND revoked_at IS NULL`, tenantID, deviceID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if active != 0 {
		t.Fatalf("active refresh rows for %s/%s after revocation = %d", tenantID, deviceID, active)
	}
}

func TestPGDeviceRevocationMigrationDownAndUp(t *testing.T) {
	_, fleetStore, _ := newPGDeviceRevocationTestStores(t)
	db := fleetStore.db
	ctx := context.Background()
	if err := migrate.Down(ctx, db, 24); err != nil {
		t.Fatal(err)
	}
	var columns int
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'demo' AND table_name = 'fleet_devices' AND column_name = 'revoked_at'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 0 {
		t.Fatalf("revoked_at columns after down migration = %d, want 0", columns)
	}
	var indexExists bool
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM pg_indexes WHERE schemaname = 'demo'
		AND tablename = 'fleet_devices' AND indexname = 'fleet_devices_active_tenant'
	)`).Scan(&indexExists); err != nil {
		t.Fatal(err)
	}
	if indexExists {
		t.Fatal("active fleet index still exists after down migration")
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'demo' AND table_name = 'fleet_devices' AND column_name = 'revoked_at'`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 1 {
		t.Fatalf("revoked_at columns after up migration = %d, want 1", columns)
	}
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM pg_indexes WHERE schemaname = 'demo'
		AND tablename = 'fleet_devices' AND indexname = 'fleet_devices_active_tenant'
	)`).Scan(&indexExists); err != nil {
		t.Fatal(err)
	}
	if !indexExists {
		t.Fatal("active fleet index is missing after up migration")
	}
}

func TestPGDeviceRevocationMigrationRefusesToDropTombstones(t *testing.T) {
	_, fleetStore, _ := newPGDeviceRevocationTestStores(t)
	db := fleetStore.db
	ctx := t.Context()
	if err := fleetStore.RegisterDevice(&FleetDevice{
		DeviceID: "device-123", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "downgrade-guard", EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if revoked, err := fleetStore.RevokeDevice(ctx, "tenant-a", "device-123"); err != nil || !revoked {
		t.Fatalf("revoke durable test device = %t, %v", revoked, err)
	}

	migrationDown := true
	t.Cleanup(func() {
		if migrationDown {
			_ = migrate.Up(context.Background(), db, nil)
		}
	})
	if err := migrate.Down(ctx, db, 24); err == nil || !strings.Contains(err.Error(), "migration 25 downgrade refused") {
		t.Fatalf("v25 downgrade error = %v, want tombstone refusal", err)
	}
	version, err := migrate.CurrentVersion(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if version != 25 {
		t.Fatalf("schema version after refused v25 downgrade = %d, want 25", version)
	}
	var tombstones int
	if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_devices
		WHERE tenant_id = 'tenant-a' AND device_id = 'device-123' AND revoked_at IS NOT NULL`).Scan(&tombstones); err != nil {
		t.Fatal(err)
	}
	if tombstones != 1 {
		t.Fatalf("durable tombstones after refused downgrade = %d, want 1", tombstones)
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	migrationDown = false
}

func TestPGDeviceRevocationMigrationRefusesGenerationBoundCredentials(t *testing.T) {
	_, fleetStore, _ := newPGDeviceRevocationTestStores(t)
	db := fleetStore.db
	ctx := t.Context()
	if err := fleetStore.RegisterDevice(&FleetDevice{
		DeviceID: "device-generation", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "downgrade-generation-guard", DeviceCredentialID: uuid.NewString(),
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	if err := migrate.Down(ctx, db, 24); err == nil || !strings.Contains(err.Error(), "migration 25 downgrade refused") {
		t.Fatalf("generation-bound downgrade error = %v, want refusal", err)
	}
	version, err := migrate.CurrentVersion(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if version != 25 {
		t.Fatalf("schema version after refused generation downgrade = %d, want 25", version)
	}
	var credentialID string
	var revoked bool
	if err := db.QueryRow(`SELECT device_credential_id, revoked_at IS NOT NULL FROM demo.fleet_devices
		WHERE tenant_id = 'tenant-a' AND device_id = 'device-generation'`).Scan(&credentialID, &revoked); err != nil {
		t.Fatal(err)
	}
	if credentialID != recoveryDeviceCredentialID || !revoked {
		t.Fatalf("protected downgrade state = %q revoked=%t, want recovery/revoked", credentialID, revoked)
	}
}

func TestPGDeviceRevocationMigrationSerializesConcurrentEnrollment(t *testing.T) {
	_, fleetStore, _ := newPGDeviceRevocationTestStores(t)
	db := fleetStore.db
	ctx := t.Context()
	if err := migrate.Down(ctx, db, 25); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = migrate.Up(context.Background(), db, nil) })

	enrollmentTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := registerFleetDevicePGContext(ctx, enrollmentTx, &FleetDevice{
		DeviceID: "device-concurrent", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "concurrent-enrollment", DeviceCredentialID: uuid.NewString(),
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		_ = enrollmentTx.Rollback()
		t.Fatal(err)
	}
	downDone := make(chan error, 1)
	go func() { downDone <- migrate.Down(ctx, db, 24) }()
	select {
	case err := <-downDone:
		_ = enrollmentTx.Rollback()
		t.Fatalf("migration completed before concurrent enrollment committed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := enrollmentTx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-downDone; err == nil || !strings.Contains(err.Error(), "migration 25 downgrade refused") {
		t.Fatalf("concurrent enrollment downgrade error = %v, want refusal", err)
	}
	version, err := migrate.CurrentVersion(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if version != 25 {
		t.Fatalf("schema version after concurrent enrollment refusal = %d, want 25", version)
	}
}
