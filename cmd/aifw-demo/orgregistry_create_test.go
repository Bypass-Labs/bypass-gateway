package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestOrgRegistryCreateRejectsDuplicateAdminEmail(t *testing.T) {
	registry := NewOrgRegistry()
	first := &OrgRecord{TenantID: "first", AppID: "app-first", AdminEmail: "Admin@Example.com", AdminAuthSource: authSourceBuiltin}
	second := &OrgRecord{TenantID: "second", AppID: "app-second", AdminEmail: "admin@example.com", AdminAuthSource: authSourceBuiltin}
	if err := registry.Create(first); err != nil {
		t.Fatal(err)
	}
	if err := registry.Create(second); !errors.Is(err, ErrOrgAlreadyExists) {
		t.Fatalf("duplicate email error = %v, want ErrOrgAlreadyExists", err)
	}
	got, ok := registry.GetByEmail(" ADMIN@example.COM ")
	if !ok || got.TenantID != "first" {
		t.Fatalf("email lookup = (%+v, %v), want first org", got, ok)
	}
}

func TestOrgRegistryCreateRequiresAdministratorAuthenticationSource(t *testing.T) {
	registry := NewOrgRegistry()
	for name, source := range map[string]string{"missing": "", "unknown": "password", "legacy": authSourceLegacy} {
		t.Run(name, func(t *testing.T) {
			err := registry.Create(&OrgRecord{
				TenantID: "tenant-" + name, AppID: "app-" + name,
				AdminEmail: "admin-" + name + "@example.com", AdminAuthSource: source,
			})
			if err == nil {
				t.Fatal("invalid administrator authentication source was accepted")
			}
		})
	}
}

func TestOrgRegistryLifecycleDefaultsAndActiveOnlyLookups(t *testing.T) {
	registry := NewOrgRegistry()
	createdAt := time.Date(2026, 7, 25, 16, 0, 0, 0, time.UTC)
	if err := registry.Create(&OrgRecord{
		TenantID: "tenant-a", AppID: "app-a", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceBuiltin, CreatedAt: createdAt,
	}); err != nil {
		t.Fatal(err)
	}
	active, err := registry.LookupByTenant(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if active.LifecycleState != orgLifecycleActive || active.LifecycleRevision != 1 ||
		!active.SessionValidAfter.Equal(time.Unix(0, 0).UTC()) {
		t.Fatalf("active lifecycle defaults = %+v", active)
	}

	deletedAt := createdAt.Add(time.Hour)
	recoveryExpiresAt := deletedAt.Add(30 * 24 * time.Hour)
	deleted, err := registry.scheduleDeleteMemory(
		context.Background(), "tenant-a", "deleted-app-a", 1, deletedAt, recoveryExpiresAt,
		bytes.Repeat([]byte{0x41}, 32), "requested by platform owner",
	)
	if err != nil {
		t.Fatal(err)
	}
	if deleted.LifecycleState != orgLifecycleDeletionPending || deleted.LifecycleRevision != 2 ||
		deleted.AppID != "deleted-app-a" || !deleted.SessionValidAfter.Equal(nextJWTSecond(deletedAt)) {
		t.Fatalf("deleted lifecycle = %+v", deleted)
	}
	for name, lookup := range map[string]func() error{
		"tenant": func() error {
			_, err := registry.LookupByTenant(context.Background(), "tenant-a")
			return err
		},
		"email": func() error {
			_, err := registry.LookupByEmail(context.Background(), "admin@example.com")
			return err
		},
		"tombstone app": func() error {
			_, err := registry.LookupByAppID(context.Background(), "deleted-app-a")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := lookup(); !errors.Is(err, ErrOrgDeletionPending) {
				t.Fatalf("lookup error = %v, want ErrOrgDeletionPending", err)
			}
		})
	}
	if _, err := registry.LookupByAppID(context.Background(), "app-a"); !errors.Is(err, ErrOrgNotFound) {
		t.Fatalf("old App ID error = %v, want ErrOrgNotFound", err)
	}
	if listed, err := registry.ListAll(); err != nil || len(listed) != 0 {
		t.Fatalf("active list = %+v, %v", listed, err)
	}
	includingDeleted, err := registry.ListAllIncludingDeleted()
	if err != nil || len(includingDeleted) != 1 || includingDeleted[0].LifecycleState != orgLifecycleDeletionPending {
		t.Fatalf("inclusive list = %+v, %v", includingDeleted, err)
	}
}

func TestOrgRegistryRestoreRequiresRevisionAndRecoveryDeadline(t *testing.T) {
	registry := NewOrgRegistry()
	if err := registry.Create(&OrgRecord{
		TenantID: "tenant-a", AppID: "app-a", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceBuiltin,
	}); err != nil {
		t.Fatal(err)
	}
	deletedAt := time.Date(2026, 7, 25, 17, 0, 0, 0, time.UTC)
	recoveryExpiresAt := deletedAt.Add(30 * 24 * time.Hour)
	if _, err := registry.scheduleDeleteMemory(context.Background(), "tenant-a", "deleted-app-a", 1,
		deletedAt, recoveryExpiresAt, bytes.Repeat([]byte{0x41}, 32), "requested by platform owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.restoreMemory(context.Background(), "tenant-a", "app-restored", 1, deletedAt.Add(time.Hour)); !errors.Is(err, ErrOrgLifecycleConflict) {
		t.Fatalf("stale revision restore error = %v", err)
	}
	if _, err := registry.restoreMemory(context.Background(), "tenant-a", "app-restored", 2, recoveryExpiresAt); !errors.Is(err, ErrOrgRecoveryExpired) {
		t.Fatalf("expired restore error = %v", err)
	}
	restored, err := registry.restoreMemory(context.Background(), "tenant-a", "app-restored", 2, recoveryExpiresAt.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if restored.LifecycleState != orgLifecycleActive || restored.LifecycleRevision != 3 ||
		restored.AppID != "app-restored" || restored.DeletedAt != nil || restored.RecoveryExpiresAt != nil {
		t.Fatalf("restored lifecycle = %+v", restored)
	}
	if _, err := registry.LookupByAppID(context.Background(), "deleted-app-a"); !errors.Is(err, ErrOrgNotFound) {
		t.Fatalf("tombstone App ID survived restore: %v", err)
	}
}
