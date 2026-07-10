package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRefreshStoreHashesAndRotatesToken(t *testing.T) {
	store := NewRefreshStore()
	token, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatalf("Store: %v", err)
	}
	if len(token) != 43 {
		t.Fatalf("token length = %d, want 43 characters of 256-bit base64url", len(token))
	}
	if _, ok := store.entries[token]; ok {
		t.Fatal("raw refresh token was stored in memory")
	}
	initial := store.entries[refreshTokenDigest(token)]
	if initial == nil {
		t.Fatal("refresh token digest was not stored")
	}
	if initial.FamilyID == "" || initial.Generation != 0 {
		t.Fatalf("initial family metadata = %q/%d, want non-empty/0", initial.FamilyID, initial.Generation)
	}
	for key := range store.entries {
		if !strings.HasPrefix(key, "sha256:") {
			t.Fatalf("stored key %q is not a digest", key)
		}
	}

	if _, _, err := store.Rotate(context.Background(), token, "app-b", "device-123"); err == nil {
		t.Fatal("wrong app_id unexpectedly rotated token")
	}
	if _, _, err := store.Rotate(context.Background(), token, "app-a", "device-456"); err == nil {
		t.Fatal("wrong device_id unexpectedly rotated token")
	}
	if initial.ConsumedAt != nil || initial.RevokedAt != nil {
		t.Fatalf("wrong-scope attempts changed token state: %+v", initial)
	}

	entry, replacement, err := store.Rotate(context.Background(), token, "app-a", "device-123")
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if entry.Email != "admin@example.com" || entry.TenantID != "tenant-a" || entry.DeviceID != "device-123" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	if replacement == "" || replacement == token {
		t.Fatal("rotation did not issue a distinct replacement")
	}
	if initial.ConsumedAt == nil {
		t.Fatal("consumed token was not retained as a replay marker")
	}
	next := store.entries[refreshTokenDigest(replacement)]
	if next == nil {
		t.Fatal("replacement digest was not stored")
	}
	if next.FamilyID != initial.FamilyID || next.Generation != 1 || next.ConsumedAt != nil {
		t.Fatalf("replacement family metadata = %+v", next)
	}

	if _, _, err := store.Rotate(context.Background(), token, "app-a", "device-123"); !errors.Is(err, errRefreshTokenReplay) {
		t.Fatalf("replay error = %v, want %v", err, errRefreshTokenReplay)
	}
	if next.RevokedAt == nil {
		t.Fatal("replay did not revoke the active replacement")
	}
	if _, _, err := store.Rotate(context.Background(), replacement, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("revoked replacement error = %v, want invalid token", err)
	}
}

func TestRefreshStoreAdvancesGenerationsWithoutReplay(t *testing.T) {
	store := NewRefreshStore()
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := store.Rotate(context.Background(), first, "app-a", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	_, third, err := store.Rotate(context.Background(), second, "app-a", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	thirdEntry := store.entries[refreshTokenDigest(third)]
	if thirdEntry == nil || thirdEntry.Generation != 2 || thirdEntry.RevokedAt != nil {
		t.Fatalf("third generation = %+v", thirdEntry)
	}
	if _, _, err := store.Rotate(context.Background(), third, "app-a", "device-123"); err != nil {
		t.Fatalf("active family failed to continue rotating: %v", err)
	}
}

func TestRefreshStoreReplayDoesNotRevokeAnotherFamily(t *testing.T) {
	store := NewRefreshStore()
	firstA, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	firstB, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	_, secondA, err := store.Rotate(context.Background(), firstA, "app-a", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Rotate(context.Background(), firstA, "app-a", "device-123"); !errors.Is(err, errRefreshTokenReplay) {
		t.Fatalf("replay error = %v", err)
	}
	if _, _, err := store.Rotate(context.Background(), secondA, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("replayed family replacement error = %v", err)
	}
	if _, _, err := store.Rotate(context.Background(), firstB, "app-a", "device-123"); err != nil {
		t.Fatalf("independent family was revoked: %v", err)
	}
}

func TestRefreshStoreConcurrentReplayRevokesWinner(t *testing.T) {
	store := NewRefreshStore()
	token, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	type result struct {
		replacement string
		err         error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, replacement, err := store.Rotate(context.Background(), token, "app-a", "device-123")
			results <- result{replacement: replacement, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var replacement string
	var successes, replays int
	for result := range results {
		switch {
		case result.err == nil:
			successes++
			replacement = result.replacement
		case errors.Is(result.err, errRefreshTokenReplay):
			replays++
		default:
			t.Fatalf("unexpected concurrent rotation error: %v", result.err)
		}
	}
	if successes != 1 || replays != 1 {
		t.Fatalf("successes/replays = %d/%d, want 1/1", successes, replays)
	}
	if _, _, err := store.Rotate(context.Background(), replacement, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("winner replacement survived replay detection: %v", err)
	}
}

func TestRefreshStoreRotatesLegacyMemoryToken(t *testing.T) {
	store := NewRefreshStore()
	store.entries["legacy-uuid-token"] = &refreshEntry{
		AppID: "app-a", Email: deviceSubject("tenant-a", "device-123"), TenantID: "tenant-a", ExpiresAt: time.Now().Add(time.Hour),
	}

	entry, replacement, err := store.Rotate(context.Background(), "legacy-uuid-token", "app-a", "device-123")
	if err != nil {
		t.Fatalf("Rotate legacy token: %v", err)
	}
	if entry.TenantID != "tenant-a" || entry.FamilyID == "" || entry.ConsumedAt == nil {
		t.Fatalf("legacy entry was not upgraded: %+v", entry)
	}
	next := store.entries[refreshTokenDigest(replacement)]
	if next == nil || next.DeviceID != "device-123" || next.FamilyID != entry.FamilyID || next.Generation != 1 {
		t.Fatalf("legacy replacement = %+v", next)
	}
}

func TestRefreshStoreRotateReturnsDetachedEntry(t *testing.T) {
	store := NewRefreshStore()
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	stored := store.entries[refreshTokenDigest(first)]
	entry, _, err := store.Rotate(context.Background(), first, "app-a", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	if entry == stored || entry.ConsumedAt == stored.ConsumedAt {
		t.Fatal("Rotate returned pointers owned by the in-memory store")
	}
	entry.Roles[0] = "mutated"
	if stored.Roles[0] != "admin" {
		t.Fatal("returned roles alias the in-memory store")
	}
	if _, _, err := store.Rotate(context.Background(), first, "app-a", "device-123"); !errors.Is(err, errRefreshTokenReplay) {
		t.Fatalf("replay error = %v", err)
	}
	if entry.RevokedAt != nil {
		t.Fatal("concurrent replay mutated the detached returned entry")
	}
	if stored.RevokedAt == nil {
		t.Fatal("replay did not revoke the stored family")
	}
}

func TestRefreshStoreRevokeDeviceIsTenantScoped(t *testing.T) {
	store := NewRefreshStore()
	firstA, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	_, secondA, err := store.Rotate(context.Background(), firstA, "app-a", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	firstB, err := store.Store("app-b", "admin@example.com", "tenant-b", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	store.entries["legacy-device"] = &refreshEntry{
		AppID: "app-a", Email: deviceSubject("tenant-a", "device-123"), TenantID: "tenant-a", ExpiresAt: time.Now().Add(time.Hour),
	}
	store.entries["legacy-human"] = &refreshEntry{
		AppID: "app-a", Email: "human@example.com", TenantID: "tenant-a", ExpiresAt: time.Now().Add(time.Hour),
	}

	if err := store.RevokeDevice(context.Background(), "tenant-a", "device-123"); err != nil {
		t.Fatal(err)
	}
	for key, entry := range store.entries {
		if refreshEntryBelongsToDevice(entry, "tenant-a", "device-123") && entry.RevokedAt == nil {
			t.Fatalf("tenant-a device token %q was not revoked", key)
		}
	}
	if store.entries["legacy-human"].RevokedAt != nil {
		t.Fatal("unbound legacy human session was revoked by device ID")
	}
	if _, _, err := store.Rotate(context.Background(), secondA, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("revoked tenant-a replacement error = %v", err)
	}
	if _, _, err := store.Rotate(context.Background(), firstB, "app-b", "device-123"); err != nil {
		t.Fatalf("tenant-b family was revoked through tenant-a: %v", err)
	}
}
