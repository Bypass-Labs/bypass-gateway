//go:build integration

package main

import (
	"database/sql"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
)

func TestPGUserPreferencesPersistWithoutWorkspaceAndSeparateProviders(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for user-preferences integration tests")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := migrate.Up(t.Context(), db, nil); err != nil {
		t.Fatal(err)
	}
	email := "locale-" + uuid.NewString() + "@example.test"
	key, _, err := individualProfileIdentity(email, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM demo.user_preferences WHERE identity_hash=$1`, key); err != nil {
			t.Error(err)
		}
	})
	store := NewPGUserPreferencesStore(db)
	got, err := store.Get(t.Context(), email, authSourceNative)
	if err != nil || got.Language != "en" {
		t.Fatalf("default=%+v %v", got, err)
	}
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM demo.user_preferences WHERE identity_hash=$1`, key).Scan(&count); err != nil || count != 0 {
		t.Fatalf("GET created row count=%d err=%v", count, err)
	}
	for _, lang := range []string{"ar", "ar", "es"} {
		if err := store.SetLanguage(t.Context(), email, authSourceNative, lang); err != nil {
			t.Fatal(err)
		}
	}
	restarted := NewPGUserPreferencesStore(db)
	got, err = restarted.Get(t.Context(), email, authSourceNative)
	if err != nil || got.Language != "es" {
		t.Fatalf("restart=%+v %v", got, err)
	}
	got, err = restarted.Get(t.Context(), email, authSourceFirebase)
	if err != nil || got.Language != "en" {
		t.Fatalf("provider isolation=%+v %v", got, err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.user_preferences WHERE identity_hash=$1`, key).Scan(&count); err != nil || count != 1 {
		t.Fatalf("upsert count=%d err=%v", count, err)
	}
	var wg sync.WaitGroup
	for _, language := range []string{"en", "ru", "es", "ar"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := NewPGUserPreferencesStore(db).SetLanguage(t.Context(), email, authSourceNative, language); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	got, err = restarted.Get(t.Context(), email, authSourceNative)
	if err != nil || !supportedLanguage(got.Language) {
		t.Fatalf("concurrent persistence=%+v err=%v", got, err)
	}
	var timestampsValid bool
	if err := db.QueryRow(`SELECT updated_at >= created_at FROM demo.user_preferences WHERE identity_hash=$1`, key).Scan(&timestampsValid); err != nil || !timestampsValid {
		t.Fatalf("concurrent timestamps invalid=%t err=%v", !timestampsValid, err)
	}
	// A downgrade cannot erase a durable preference. The attempted migration
	// fails in its transaction, leaving both schema and saved value intact.
	if err := migrate.Down(t.Context(), db, 43); err == nil || !strings.Contains(err.Error(), "durable user preferences exist") {
		t.Fatalf("nonempty migration downgrade=%v", err)
	}
	if persisted, err := restarted.Get(t.Context(), email, authSourceNative); err != nil || persisted != got {
		t.Fatalf("refused downgrade changed preferences=%+v err=%v", persisted, err)
	}
	for _, lang := range []string{"fr", "AR", "ar-SA", ""} {
		if _, err := db.Exec(`UPDATE demo.user_preferences SET language=$1 WHERE identity_hash=$2`, lang, key); err == nil {
			t.Fatalf("schema accepted %q", lang)
		}
	}
	if _, err := db.Exec(`UPDATE demo.user_preferences SET auth_source='device' WHERE identity_hash=$1`, key); err == nil {
		t.Fatal("schema accepted non-web provider")
	}
}
